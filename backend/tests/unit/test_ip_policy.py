from ipaddress import ip_address

import pytest

from app.security.exceptions import AddressDenied
from app.security.ip_policy import validate_address, validate_address_set


@pytest.mark.parametrize("raw", ["8.8.8.8", "1.1.1.1", "2606:4700::1111"])
def test_public_unicast(raw):
    # These are only parsed; no connections are made.
    assert validate_address(raw) == ip_address(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.0.1",
        "192.0.0.9",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::a00:1",
        "2001:db8::1",
        "2002::1",
        "3fff::1",
        "fc00::1",
        "fe80::1%eth0",
        "ff02::1",
        "not-an-ip",
    ],
)
def test_deny_special_and_invalid_addresses(raw):
    with pytest.raises(AddressDenied):
        validate_address(raw)


def test_mixed_answer_fails_closed():
    with pytest.raises(AddressDenied):
        validate_address_set(["8.8.8.8", "10.0.0.1"])


def test_empty_answer_fails_closed():
    with pytest.raises(AddressDenied):
        validate_address_set([])


def test_malformed_answer_fails_closed():
    with pytest.raises(AddressDenied):
        validate_address_set(["8.8.8.8", "bad"])


def test_oversized_answer_fails_closed():
    with pytest.raises(AddressDenied):
        validate_address_set(["8.8.8.8"] * 65)


def test_deduplicate_without_losing_order():
    assert validate_address_set(["8.8.8.8", "1.1.1.1", "8.8.8.8"]) == (
        ip_address("8.8.8.8"),
        ip_address("1.1.1.1"),
    )
