"""Resolve authorized DNS destinations with a shared, bounded lifetime.

Only the operator's resolver is used. This is not DNSSEC verification.
The transport must connect to selected_ip, never resolve the hostname again.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from math import isfinite
from time import monotonic

import dns.exception
import dns.resolver

from app.security.exceptions import (
    AddressDenied,
    DNSResolutionError,
    SecurityTimeout,
)
from app.security.ip_policy import (
    MAX_DNS_ADDRESSES,
    IPAddress,
    validate_address_set,
)
from app.security.url_validator import ScopedURL, TargetScope, validate_url

DNS_TIMEOUT_SECONDS = 3.0


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Internal result of scope and DNS policy checks, not a client input model."""

    target: ScopedURL
    approved_ips: tuple[IPAddress, ...]

    @property
    def selected_ip(self) -> IPAddress:
        # Deterministic single-peer selection; no implicit fallback or retries.
        return self.approved_ips[0]


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise SecurityTimeout()
    return remaining


class DNSResolver:
    """Resolve both address families; reject incomplete or mixed unsafe answers."""

    def __init__(self, resolver: dns.resolver.Resolver | None = None) -> None:
        # Dependency injection is for trusted application code and offline tests.
        try:
            self._resolver = resolver if resolver is not None else dns.resolver.Resolver()
        except (dns.exception.DNSException, OSError):
            raise DNSResolutionError() from None

    def resolve_target(
        self,
        raw_url: str,
        scopes: Iterable[TargetScope] = (),
        *,
        redirect: bool = False,
        scan_deadline: float | None = None,
    ) -> ValidatedTarget:
        # Authorize before issuing any DNS query, including on redirects.
        target = validate_url(raw_url, scopes, redirect=redirect)
        deadline = monotonic() + DNS_TIMEOUT_SECONDS
        if scan_deadline is not None:
            if not isfinite(scan_deadline):
                raise SecurityTimeout()
            deadline = min(deadline, scan_deadline)

        addresses: list[str] = []
        # A terminal dot and search=False prevent search-domain expansion.
        qname = target.hostname + "."
        for record_type in ("A", "AAAA"):
            lifetime = _remaining(deadline)
            try:
                answer = self._resolver.resolve(
                    qname, record_type, lifetime=lifetime, search=False
                )
                for record in answer:
                    if len(addresses) >= MAX_DNS_ADDRESSES:
                        raise AddressDenied()
                    addresses.append(record.address)
            except dns.resolver.NoAnswer:
                # NODATA is allowed, provided the other family resolves safely.
                pass
            except dns.exception.Timeout:
                raise SecurityTimeout() from None
            except (dns.exception.DNSException, OSError):
                # NXDOMAIN, SERVFAIL/no nameservers, and other failures deny access.
                raise DNSResolutionError() from None
            _remaining(deadline)

        approved = validate_address_set(addresses)
        return ValidatedTarget(target=target, approved_ips=approved)
