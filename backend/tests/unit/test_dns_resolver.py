from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import dns.resolver
import pytest

from app.security import dns_resolver as module
from app.security.dns_resolver import DNSResolver
from app.security.exceptions import (
    AddressDenied,
    DNSResolutionError,
    ScopeDenied,
    SecurityTimeout,
)
from app.security.url_validator import TargetScope

URL = "https://example.com/"
SCOPES = (TargetScope("example.com"),)


def answer(*addresses):
    return [SimpleNamespace(address=address) for address in addresses]


def service(*responses):
    resolver = Mock(spec=dns.resolver.Resolver)
    resolver.resolve.side_effect = responses
    return DNSResolver(resolver), resolver


def test_resolves_both_families_and_selects_one_address():
    guard, resolver = service(answer("8.8.8.8"), answer("2606:4700::1111"))
    result = guard.resolve_target(URL, SCOPES)
    assert result.target.url == URL
    assert result.approved_ips == (
        ip_address("8.8.8.8"), ip_address("2606:4700::1111")
    )
    assert result.selected_ip == ip_address("8.8.8.8")
    assert [call.args for call in resolver.resolve.call_args_list] == [
        ("example.com.", "A"), ("example.com.", "AAAA")
    ]
    for call in resolver.resolve.call_args_list:
        assert call.kwargs["search"] is False
        assert 0 < call.kwargs["lifetime"] <= 3


@pytest.mark.parametrize("missing_first", [True, False])
def test_single_address_family_is_supported(missing_first):
    responses = (
        (dns.resolver.NoAnswer(), answer("2606:4700::1111"))
        if missing_first
        else (answer("8.8.8.8"), dns.resolver.NoAnswer())
    )
    guard, _ = service(*responses)
    result = guard.resolve_target(URL, SCOPES)
    assert len(result.approved_ips) == 1


def test_unauthorized_target_never_resolves():
    guard, resolver = service()
    with pytest.raises(ScopeDenied):
        guard.resolve_target(URL)
    resolver.resolve.assert_not_called()


def test_mixed_public_and_private_families_denied():
    guard, _ = service(answer("8.8.8.8"), answer("::1"))
    with pytest.raises(AddressDenied):
        guard.resolve_target(URL, SCOPES)


def test_no_addresses_denied():
    guard, _ = service(dns.resolver.NoAnswer(), dns.resolver.NoAnswer())
    with pytest.raises(AddressDenied):
        guard.resolve_target(URL, SCOPES)


@pytest.mark.parametrize(
    "failure", [dns.resolver.NXDOMAIN(), dns.resolver.NoNameservers(), OSError()]
)
def test_partial_resolution_failure_does_not_approve(failure):
    guard, _ = service(answer("8.8.8.8"), failure)
    with pytest.raises(DNSResolutionError):
        guard.resolve_target(URL, SCOPES)


def test_timeout_does_not_approve_partial_result():
    guard, _ = service(answer("8.8.8.8"), dns.exception.Timeout())
    with pytest.raises(SecurityTimeout):
        guard.resolve_target(URL, SCOPES)


def test_overall_deadline_blocks_dns(monkeypatch):
    monkeypatch.setattr(module, "monotonic", lambda: 100.0)
    guard, resolver = service()
    with pytest.raises(SecurityTimeout):
        guard.resolve_target(URL, SCOPES, scan_deadline=100.0)
    resolver.resolve.assert_not_called()


def test_address_families_share_one_deadline(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(module, "monotonic", lambda: now[0])
    guard, resolver = service()

    def resolve(_name, record_type, **kwargs):
        if record_type == "A":
            assert kwargs["lifetime"] == pytest.approx(2.5)
            now[0] += 2
            return answer("8.8.8.8")
        assert kwargs["lifetime"] == pytest.approx(0.5)
        return answer("2606:4700::1111")

    resolver.resolve.side_effect = resolve
    guard.resolve_target(URL, SCOPES, scan_deadline=102.5)


def test_late_answer_is_not_accepted(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(module, "monotonic", lambda: now[0])
    guard, resolver = service()

    def resolve(*_args, **_kwargs):
        now[0] += 4
        return answer("8.8.8.8")

    resolver.resolve.side_effect = resolve
    with pytest.raises(SecurityTimeout):
        guard.resolve_target(URL, SCOPES)
    assert resolver.resolve.call_count == 1


def test_oversized_answer_denied():
    guard, _ = service(answer(*(["8.8.8.8"] * 65)))
    with pytest.raises(AddressDenied):
        guard.resolve_target(URL, SCOPES)
