"""Strict URL syntax and exact-host authorization for external mode.

No DNS or network I/O takes place here. A scoped URL is not yet a validated
network destination and must never be passed directly to an HTTP client.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass

from app.security.exceptions import InvalidTarget, ScopeDenied

MAX_URL_LENGTH = 2048
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TLD = re.compile(r"[a-z][a-z0-9-]*", re.ASCII)
_URL = re.compile(
    r"(https?)://([a-z0-9.-]+)(?::([0-9]{1,5}))?(/[a-z0-9._~/-]*)?",
    re.ASCII | re.IGNORECASE,
)
_PATH = re.compile(r"/[a-zA-Z0-9._~/-]*", re.ASCII)


def canonical_hostname(host: str) -> str:
    """Accept only unambiguous ASCII DNS hostnames, not literal IPs."""
    if not isinstance(host, str) or not host.isascii() or len(host) > 253:
        raise InvalidTarget()
    host = host.lower()
    labels = host.split(".")
    if (
        len(labels) < 2
        or not all(_LABEL.fullmatch(label) for label in labels)
        or not _TLD.fullmatch(labels[-1])
        or re.fullmatch(r"0x[0-9a-f]+", labels[-1])
    ):
        raise InvalidTarget()
    return host


def _validate_path(path: str) -> str:
    """Only accept simple literal paths; no decoding or dot normalization."""
    if (
        not isinstance(path, str)
        or len(path) > MAX_URL_LENGTH
        or not _PATH.fullmatch(path)
        or "//" in path
        or any(part in {".", ".."} for part in path.split("/"))
    ):
        raise InvalidTarget()
    return path


@dataclass(frozen=True, slots=True)
class TargetScope:
    """Operator-provided authorization, never constructed from API input."""

    hostname: str
    redirect_paths: frozenset[str] = frozenset({"/"})
    schemes: frozenset[str] = frozenset({"http", "https"})

    def __post_init__(self) -> None:
        object.__setattr__(self, "hostname", canonical_hostname(self.hostname))
        paths = frozenset(_validate_path(path) for path in self.redirect_paths)
        schemes = frozenset(self.schemes)
        if not schemes or not schemes <= {"http", "https"}:
            raise InvalidTarget()
        object.__setattr__(self, "redirect_paths", paths)
        object.__setattr__(self, "schemes", schemes)


@dataclass(frozen=True, slots=True)
class ScopedURL:
    """Authorized URL syntax only; DNS and IP checks are still required."""

    scheme: str
    hostname: str
    port: int
    path: str

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.hostname}{self.path}"


def validate_url(
    raw: str,
    scopes: Iterable[TargetScope] = (),
    *,
    redirect: bool = False,
) -> ScopedURL:
    """Validate initial root URL or explicitly authorized redirect path.

    The caller must separately enforce redirect downgrade and hop budgets.
    """
    if not isinstance(raw, str) or not raw.isascii() or len(raw) > MAX_URL_LENGTH:
        raise InvalidTarget()
    match = _URL.fullmatch(raw)
    if match is None:
        raise InvalidTarget()
    scheme, host, explicit_port, raw_path = match.groups()
    scheme = scheme.lower()
    hostname = canonical_hostname(host)
    port = 443 if scheme == "https" else 80
    if explicit_port is not None and explicit_port != str(port):
        raise InvalidTarget()
    path = _validate_path(raw_path or "/")
    if not redirect and path != "/":
        raise InvalidTarget()

    for scope in scopes:
        if (
            hostname == scope.hostname
            and scheme in scope.schemes
            and (not redirect or path in scope.redirect_paths)
        ):
            return ScopedURL(scheme, hostname, port, path)
    raise ScopeDenied()
