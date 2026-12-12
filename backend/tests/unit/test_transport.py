import socket
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import Mock

import pycurl
import pytest

from app.security.dns_resolver import ValidatedTarget
from app.security.exceptions import (
    AddressDenied,
    CertificateVerificationError,
    ResponseLimitExceeded,
    ScopeDenied,
    SecurityTimeout,
    TransportError,
)
from app.security.limits import MAX_BODY_BYTES, MAX_HEADER_BYTES, ScanBudget
from app.security.transport import SecureHTTPTransport
from app.security.url_validator import TargetScope, validate_url

SCOPES = (TargetScope("example.com"),)


def target(ip="8.8.8.8"):
    return ValidatedTarget(
        validate_url("https://example.com/", SCOPES), (ip_address(ip),)
    )


@pytest.fixture
def transfer(monkeypatch):
    curl = Mock()
    options = {}
    curl.setopt.side_effect = lambda key, value: options.update({key: value})
    info = {
        pycurl.PRIMARY_IP: "8.8.8.8",
        pycurl.PRIMARY_PORT: 443,
        pycurl.RESPONSE_CODE: 200,
    }
    curl.getinfo.side_effect = info.__getitem__

    def perform():
        for line in (
            b"HTTP/1.1 200 OK\r\n",
            b"Set-Cookie: a=secret\r\n",
            b"Set-Cookie: b=secret\r\n",
            b"\r\n",
        ):
            assert options[pycurl.HEADERFUNCTION](line) == len(line)
        assert options[pycurl.WRITEFUNCTION](b"hello") == 5

    curl.perform.side_effect = perform
    monkeypatch.setattr(pycurl, "Curl", lambda: curl)
    return curl, options, info


def test_pinned_request_and_security_options(transfer):
    curl, options, _ = transfer
    result = SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    assert result.status == 200
    assert result.body_bytes == 5
    assert len(result.headers) == 2
    assert "secret" not in repr(result)
    expected = {
        pycurl.URL: "https://example.com/",
        pycurl.RESOLVE: ["example.com:443:8.8.8.8"],
        pycurl.FOLLOWLOCATION: 0,
        pycurl.PROXY: "",
        pycurl.NOPROXY: "*",
        pycurl.NETRC: pycurl.NETRC_IGNORED,
        pycurl.SSL_VERIFYPEER: 1,
        pycurl.SSL_VERIFYHOST: 2,
        pycurl.FRESH_CONNECT: 1,
        pycurl.FORBID_REUSE: 1,
        pycurl.HTTP_CONTENT_DECODING: 0,
    }
    assert all(options[key] == value for key, value in expected.items())
    assert 0 < options[pycurl.TIMEOUT_MS] <= 5000
    assert 0 < options[pycurl.CONNECTTIMEOUT_MS] <= 3000
    curl.close.assert_called_once()


def test_ipv6_pin(transfer):
    _, options, info = transfer
    info[pycurl.PRIMARY_IP] = "2606:4700::1111"
    SecureHTTPTransport(SCOPES).request(target("2606:4700::1111"), ScanBudget())
    assert options[pycurl.RESOLVE] == ["example.com:443:[2606:4700::1111]"]
    assert options[pycurl.IPRESOLVE] == pycurl.IPRESOLVE_V6


def test_socket_guard_blocks_unexpected_peer(transfer):
    curl, options, _ = transfer

    def perform():
        address = SimpleNamespace(
            family=socket.AF_INET, socktype=socket.SOCK_STREAM,
            protocol=socket.IPPROTO_TCP, addr=(b"127.0.0.1", 443),
        )
        assert options[pycurl.OPENSOCKETFUNCTION](pycurl.SOCKTYPE_IPCXN, address) == -1
        raise pycurl.error(7, "sensitive destination")

    curl.perform.side_effect = perform
    with pytest.raises(AddressDenied):
        SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    curl.close.assert_called_once()


def test_socket_guard_accepts_only_pinned_peer(transfer, monkeypatch):
    curl, options, _ = transfer
    original = curl.perform.side_effect
    sock = Mock()
    monkeypatch.setattr(socket, "socket", sock)

    def perform():
        address = SimpleNamespace(
            family=socket.AF_INET, socktype=socket.SOCK_STREAM,
            protocol=socket.IPPROTO_TCP, addr=(b"8.8.8.8", 443),
        )
        assert options[pycurl.OPENSOCKETFUNCTION](
            pycurl.SOCKTYPE_IPCXN, address
        ) is sock.return_value
        original()

    curl.perform.side_effect = perform
    SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    sock.assert_called_once()


@pytest.mark.parametrize("info_key,wrong", [(pycurl.PRIMARY_IP, "1.1.1.1"), (pycurl.PRIMARY_PORT, 80)])
def test_peer_mismatch(transfer, info_key, wrong):
    curl, _, info = transfer
    info[info_key] = wrong
    with pytest.raises(AddressDenied):
        SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    curl.close.assert_called_once()


@pytest.mark.parametrize(
    ("option", "size"),
    [(pycurl.HEADERFUNCTION, MAX_HEADER_BYTES), (pycurl.WRITEFUNCTION, MAX_BODY_BYTES)],
)
def test_response_cap(transfer, option, size):
    curl, options, _ = transfer

    def perform():
        assert options[option](b"x" * (size + 1)) == 0
        raise pycurl.error(23, "write failure")

    curl.perform.side_effect = perform
    with pytest.raises(ResponseLimitExceeded):
        SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    curl.close.assert_called_once()


@pytest.mark.parametrize(
    ("code", "error"),
    [(28, SecurityTimeout), (60, CertificateVerificationError), (7, TransportError)],
)
def test_safe_error_mapping(transfer, code, error):
    curl, _, _ = transfer
    curl.perform.side_effect = pycurl.error(code, "sensitive raw details")
    with pytest.raises(error) as caught:
        SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    assert "sensitive" not in str(caught.value)
    curl.close.assert_called_once()


def test_rejects_unsafe_internal_target(transfer):
    curl, _, _ = transfer
    with pytest.raises(AddressDenied):
        SecureHTTPTransport(SCOPES).request(target("127.0.0.1"), ScanBudget())
    curl.perform.assert_not_called()


def test_scope_rechecked(transfer):
    curl, _, _ = transfer
    with pytest.raises(ScopeDenied):
        SecureHTTPTransport(()).request(target(), ScanBudget())
    curl.perform.assert_not_called()


def test_informational_headers_and_trailers_not_used(transfer):
    curl, options, _ = transfer

    def perform():
        for line in (
            b"HTTP/1.1 103 Early Hints\r\n", b"Link: early\r\n", b"\r\n",
            b"HTTP/1.1 200 OK\r\n", b"X-Test: final\r\n", b"\r\n",
            b"X-Test: trailer\r\n",
        ):
            assert options[pycurl.HEADERFUNCTION](line) == len(line)

    curl.perform.side_effect = perform
    result = SecureHTTPTransport(SCOPES).request(target(), ScanBudget())
    assert result.headers == (("x-test", "final"),)
