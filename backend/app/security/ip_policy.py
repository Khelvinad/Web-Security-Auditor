"""Conservative public-unicast policy for external assessment destinations.

The special-purpose ranges are deliberately denied even when some individual
assignments are globally reachable. Review against IANA registries regularly.
This is not a routing or firewall guarantee; pinned connections are required.
"""

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

from app.security.exceptions import AddressDenied

IPAddress = IPv4Address | IPv6Address

_IPV4_DENY = tuple(
    ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_IPV6_UNICAST = ip_network("2000::/3")
_IPV6_DENY = tuple(
    ip_network(cidr)
    for cidr in (
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "3ffe::/16",
        "3fff::/20",
    )
)
MAX_DNS_ADDRESSES = 64


def validate_address(raw: str | IPAddress) -> IPAddress:
    """Return a parsed approved address; reject unsupported address forms."""
    if not isinstance(raw, (str, IPv4Address, IPv6Address)) or "%" in str(raw):
        raise AddressDenied()
    try:
        address = ip_address(raw)
    except ValueError:
        raise AddressDenied() from None

    if isinstance(address, IPv6Address):
        # Mapped IPv4 is deliberately unsupported in v0.1, even if public.
        if address.ipv4_mapped is not None:
            raise AddressDenied()
        if address not in _IPV6_UNICAST or any(
            address in network for network in _IPV6_DENY
        ):
            raise AddressDenied()
    elif any(address in network for network in _IPV4_DENY):
        raise AddressDenied()

    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    ):
        raise AddressDenied()
    return address


def validate_address_set(addresses: Iterable[str | IPAddress]) -> tuple[IPAddress, ...]:
    """Fail closed on an empty, oversized, malformed or mixed DNS answer."""
    approved: dict[IPAddress, None] = {}
    for count, raw in enumerate(addresses, start=1):
        if count > MAX_DNS_ADDRESSES:
            raise AddressDenied()
        approved[validate_address(raw)] = None
    if not approved:
        raise AddressDenied()
    return tuple(approved)
