"""IP address classification.

Python's ``ipaddress`` module follows the IANA special-purpose registries,
so its ``is_private`` is True for far more than RFC 1918 space: loopback,
link-local, documentation ranges and reserved space all count as
"private" there. That is correct registry bookkeeping but misleading in a
diagnostics tool, so this module reports an explicit ``scope`` alongside
the raw registry flags.
"""

import ipaddress

# RFC 1918 private IPv4 space.
_PRIVATE_IPV4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]
# RFC 4193 unique local IPv6 space, the IPv6 counterpart of RFC 1918.
_UNIQUE_LOCAL_IPV6 = ipaddress.ip_network("fc00::/7")
# RFC 6598 shared address space, used for carrier-grade NAT.
_SHARED_IPV4 = ipaddress.ip_network("100.64.0.0/10")
# Documentation ranges (TEST-NET-1/2/3 and the IPv6 documentation prefix).
# These appear in examples and must never appear on a real network.
_DOCUMENTATION = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]


def _in_any(ip, networks) -> bool:
    return any(
        ip.version == network.version and ip in network for network in networks
    )


def classify_scope(ip) -> str:
    """Return a plain-language scope for an IP address.

    The order matters: several registry flags overlap (for example ::1 is
    both loopback and reserved), and the most specific, most useful label
    wins.
    """
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "link-local"
    if _in_any(ip, _DOCUMENTATION):
        return "documentation"
    if ip.version == 4 and ip in _SHARED_IPV4:
        return "shared (carrier-grade NAT)"
    if _in_any(ip, _PRIVATE_IPV4):
        return "private (RFC 1918)"
    if ip.version == 6 and ip in _UNIQUE_LOCAL_IPV6:
        return "unique local (ULA)"
    if ip.is_reserved:
        return "reserved"
    if ip.is_global:
        return "global"
    return "non-global (special-purpose)"


def get_ip_information(ip_address: str) -> dict:
    """Return classification information about an IP address.

    ``is_private`` and ``is_global`` are the standard library's registry
    flags; read ``scope`` for what the address actually is.
    """
    ip = ipaddress.ip_address(ip_address)

    return {
        "address": str(ip),
        "version": ip.version,
        "scope": classify_scope(ip),
        "is_private": ip.is_private,
        "is_global": ip.is_global,
        "is_loopback": ip.is_loopback,
        "is_link_local": ip.is_link_local,
        "is_multicast": ip.is_multicast,
        "is_reserved": ip.is_reserved,
        "is_unspecified": ip.is_unspecified,
    }
