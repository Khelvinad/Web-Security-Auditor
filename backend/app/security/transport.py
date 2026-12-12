"""Single-hop HTTP transport. Not yet wired to a public API.

Only internal, DNS-validated targets may enter this module. Header values
are transient hostile data: do not log or serialize them without redaction.
"""

import re
import socket
from dataclasses import dataclass, field
from ipaddress import ip_address

import pycurl

from app.security.dns_resolver import ValidatedTarget
from app.security.exceptions import (
    AddressDenied,
    CertificateVerificationError,
    ResponseLimitExceeded,
    SecurityTimeout,
    TransportError,
)
from app.security.ip_policy import validate_address_set
from app.security.limits import (
    CONNECT_SECONDS,
    MAX_BODY_BYTES,
    MAX_HEADER_BYTES,
    ScanBudget,
)
from app.security.url_validator import TargetScope, validate_url

_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n")
_FIELD = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Internal response; never return this object directly from an API."""

    status: int
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body_bytes: int


class _ResponseCapture:
    def __init__(self) -> None:
        self.header_bytes = 0
        self.body_bytes = 0
        self.status = 0
        self.headers: list[tuple[str, str]] = []
        self.complete = False
        self.error: TransportError | ResponseLimitExceeded | None = None

    def header(self, line: bytes) -> int:
        self.header_bytes += len(line)
        if self.header_bytes > MAX_HEADER_BYTES:
            self.error = ResponseLimitExceeded()
            return 0
        match = _STATUS.fullmatch(line)
        if match:
            if self.status >= 200:
                self.error = TransportError()
                return 0
            self.status = int(match.group(1))
            self.headers.clear()
            self.complete = False
        elif line == b"\r\n":
            self.complete = True
        elif self.complete:
            # Trailers count toward the cap but never become security headers.
            return len(line)
        else:
            name, separator, value = line.removesuffix(b"\r\n").partition(b":")
            if not self.status or not separator or not _FIELD.fullmatch(name):
                self.error = TransportError()
                return 0
            self.headers.append((name.decode("ascii").lower(), value.strip().decode("latin-1")))
        return len(line)

    def body(self, chunk: bytes) -> int:
        if self.body_bytes + len(chunk) > MAX_BODY_BYTES:
            self.error = ResponseLimitExceeded()
            return 0
        self.body_bytes += len(chunk)
        # No raw body retention in the MVP.
        return len(chunk)


class SecureHTTPTransport:
    """Fresh libcurl handle per request; no redirects or implicit IP fallback."""

    def __init__(self, scopes: tuple[TargetScope, ...]) -> None:
        self._scopes = tuple(scopes)

    def request(self, destination: ValidatedTarget, budget: ScanBudget) -> HttpResponse:
        # Revalidate internal data at the network boundary. This is defense in
        # depth, not a substitute for the DNS resolver or operator authorization.
        target = destination.target
        checked = validate_url(target.url, self._scopes, redirect=True)
        if target != checked:
            raise TransportError()
        approved = validate_address_set(destination.approved_ips)
        peer = approved[0]
        literal = f"[{peer}]" if peer.version == 6 else str(peer)
        timeout_ms = budget.claim_http()
        capture = _ResponseCapture()
        denied_socket = False

        def open_socket(purpose, address):
            nonlocal denied_socket
            # Reject unexpected socket destinations before connecting.
            try:
                host, port = address.addr[:2]
                if isinstance(host, bytes):
                    host = host.decode("ascii")
                expected_family = socket.AF_INET if peer.version == 4 else socket.AF_INET6
                allowed = (
                    purpose == pycurl.SOCKTYPE_IPCXN
                    and address.family == expected_family
                    and address.socktype == socket.SOCK_STREAM
                    and ip_address(host) == peer
                    and port == target.port
                    and (peer.version == 4 or address.addr[3] == 0)
                )
                if allowed:
                    return socket.socket(address.family, address.socktype, address.protocol)
            except (ValueError, OSError, IndexError, TypeError):
                pass
            denied_socket = True
            return -1

        curl = pycurl.Curl()
        try:
            options = {
                pycurl.URL: target.url,
                pycurl.RESOLVE: [f"{target.hostname}:{target.port}:{literal}"],
                pycurl.IPRESOLVE: (
                    pycurl.IPRESOLVE_V4 if peer.version == 4 else pycurl.IPRESOLVE_V6
                ),
                pycurl.OPENSOCKETFUNCTION: open_socket,
                pycurl.HTTP_VERSION: pycurl.CURL_HTTP_VERSION_1_1,
                pycurl.HTTPGET: 1,
                pycurl.FOLLOWLOCATION: 0,
                pycurl.MAXREDIRS: 0,
                pycurl.PROXY: "",
                pycurl.NOPROXY: "*",
                pycurl.NETRC: pycurl.NETRC_IGNORED,
                pycurl.FRESH_CONNECT: 1,
                pycurl.FORBID_REUSE: 1,
                pycurl.SSL_VERIFYPEER: 1,
                pycurl.SSL_VERIFYHOST: 2,
                pycurl.NOSIGNAL: 1,
                pycurl.CONNECTTIMEOUT_MS: min(CONNECT_SECONDS * 1000, timeout_ms),
                pycurl.TIMEOUT_MS: timeout_ms,
                pycurl.HTTP_CONTENT_DECODING: 0,
                pycurl.HTTPHEADER: ["Accept-Encoding: identity"],
                pycurl.USERAGENT: "WebSecurityAuditor/0.1",
                pycurl.HEADERFUNCTION: capture.header,
                pycurl.WRITEFUNCTION: capture.body,
            }
            if hasattr(pycurl, "PROTOCOLS_STR"):
                options[pycurl.PROTOCOLS_STR] = "http,https"
            else:
                options[pycurl.PROTOCOLS] = pycurl.PROTO_HTTP | pycurl.PROTO_HTTPS
            for option, value in options.items():
                curl.setopt(option, value)
            curl.perform()
            budget.remaining()
            if denied_socket:
                raise AddressDenied()
            if capture.error is not None:
                raise capture.error
            try:
                actual_peer = ip_address(curl.getinfo(pycurl.PRIMARY_IP))
            except ValueError:
                raise TransportError() from None
            if actual_peer != peer or curl.getinfo(pycurl.PRIMARY_PORT) != target.port:
                raise AddressDenied()
            status = curl.getinfo(pycurl.RESPONSE_CODE)
            if status < 200 or status != capture.status or not capture.complete:
                raise TransportError()
            return HttpResponse(status, tuple(capture.headers), capture.body_bytes)
        except pycurl.error as exc:
            if denied_socket:
                raise AddressDenied() from None
            if capture.error is not None:
                raise capture.error from None
            if exc.args[0] == pycurl.E_OPERATION_TIMEDOUT:
                raise SecurityTimeout() from None
            if exc.args[0] == 60:  # CURLE_PEER_FAILED_VERIFICATION
                raise CertificateVerificationError() from None
            raise TransportError() from None
        finally:
            curl.close()
