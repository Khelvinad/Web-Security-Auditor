import pytest

from app.security.exceptions import InvalidTarget, ScopeDenied
from app.security.url_validator import TargetScope, validate_url

SCOPES = (TargetScope("Example.COM", frozenset({"/", "/landing"})),)


@pytest.mark.parametrize(
    ("raw", "canonical", "port"),
    [
        ("https://example.com", "https://example.com/", 443),
        ("HTTPS://EXAMPLE.COM:443/", "https://example.com/", 443),
        ("http://example.com:80", "http://example.com/", 80),
    ],
)
def test_canonical_url(raw, canonical, port):
    target = validate_url(raw, SCOPES)
    assert target.url == canonical
    assert target.hostname == "example.com"
    assert target.port == port


@pytest.mark.parametrize(
    "raw",
    [
        "example.com",
        "ftp://example.com/",
        "https://example.com:80/",
        "https://example.com:0443/",
        "https://example.com:65536/",
        "https://example.com:/",
        "https://user@example.com/",
        "https://example.com/?x=1",
        "https://example.com/#",
        "https://example.com/path",
        "https://example.com./",
        "https://example..com/",
        "https://-example.com/",
        "https://%65xample.com/",
        "https://example.com\\/",
        "https://example.com/\n",
        " https://example.com/",
        "https://éxample.com/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://2130706433/",
        "https://0x7f.0x0.0x0.0x1/",
        "https://localhost/",
        "https://example.com//",
        "https://example.com/" + "a" * 2048,
    ],
)
def test_reject_unsupported_url(raw):
    with pytest.raises(InvalidTarget):
        validate_url(raw, SCOPES)


@pytest.mark.parametrize(
    "raw",
    [
        "https://sub.example.com/",
        "https://example.com.other.org/",
        "https://other-example.com/",
    ],
)
def test_exact_hostname_scope(raw):
    with pytest.raises(ScopeDenied):
        validate_url(raw, SCOPES)


def test_default_deny():
    with pytest.raises(ScopeDenied):
        validate_url("https://example.com/")


def test_scope_scheme_restriction():
    scope = TargetScope("example.com", schemes=frozenset({"https"}))
    with pytest.raises(ScopeDenied):
        validate_url("http://example.com/", (scope,))


def test_authorized_redirect_path():
    target = validate_url("https://example.com/landing", SCOPES, redirect=True)
    assert target.path == "/landing"


@pytest.mark.parametrize("path", ["/other", "/Landing", "/landing/"])
def test_redirect_path_requires_exact_authorization(path):
    with pytest.raises(ScopeDenied):
        validate_url(f"https://example.com{path}", SCOPES, redirect=True)


@pytest.mark.parametrize("path", ["/a/../landing", "/./landing", "/%2e%2e", "//landing"])
def test_ambiguous_redirect_paths_are_rejected(path):
    with pytest.raises(InvalidTarget):
        validate_url(f"https://example.com{path}", SCOPES, redirect=True)


@pytest.mark.parametrize("host", ["éxample.com", "a" * 254])
def test_invalid_operator_hostname(host):
    with pytest.raises(InvalidTarget):
        TargetScope(host)


@pytest.mark.parametrize("schemes", [frozenset(), frozenset({"ftp"})])
def test_invalid_operator_schemes(schemes):
    with pytest.raises(InvalidTarget):
        TargetScope("example.com", schemes=schemes)
