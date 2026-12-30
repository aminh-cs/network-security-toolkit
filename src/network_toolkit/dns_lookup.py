"""DNS record lookups using dnspython.

The standard library can only resolve a hostname to addresses
(``socket.getaddrinfo``); it cannot ask for MX, TXT or NS records or show
TTLs. That is why this module uses dnspython.

Outcomes are split in two: a name that does not exist (NXDOMAIN), a
resolver that never answers, and similar hard failures raise
``DnsLookupError``; a record type that simply has no records for an
existing name is reported per type in the result, because "this domain
has no MX records" is information, not an error.
"""

import ipaddress

import dns.exception
import dns.resolver

from .validation import validate_hostname, validate_port, validate_timeout

SUPPORTED_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")


class DnsLookupError(Exception):
    """A DNS lookup failed in a way the user should see as an error."""


def _format_record(record_type: str, rdata) -> str:
    """Format one DNS record's data as a readable string."""
    if record_type == "MX":
        return f"{rdata.preference} {str(rdata.exchange).rstrip('.')}"
    if record_type == "TXT":
        # A TXT record is a list of byte strings that form one value.
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    return rdata.to_text().rstrip(".")


def _parse_resolver_address(resolver_address: str) -> tuple[str, int]:
    """Parse ``IP`` or ``IP:port`` (``[IPv6]:port``) into (address, port)."""
    text = resolver_address.strip()
    port = 53
    if text.startswith("["):
        closing = text.find("]")
        if closing == -1:
            raise ValueError("resolver must be an IP address, optionally with :port")
        address, rest = text[1:closing], text[closing + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise ValueError("resolver port must be a number after ':'")
            port = validate_port(int(rest[1:]))
    elif text.count(":") == 1:
        address, _, port_text = text.partition(":")
        if not port_text.isdigit():
            raise ValueError("resolver port must be a number after ':'")
        port = validate_port(int(port_text))
    else:
        address = text

    try:
        ipaddress.ip_address(address)
    except ValueError:
        raise ValueError(
            f"resolver {resolver_address!r} is not a valid IP address"
        ) from None
    return address, port


def _make_resolver(resolver_address: str | None, timeout: float):
    """Build a dnspython resolver, optionally pointed at one server."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    if resolver_address is not None:
        address, port = _parse_resolver_address(resolver_address)
        resolver.nameservers = [address]
        resolver.port = port
    return resolver


def lookup_dns(
    hostname: str,
    record_types: list[str] | tuple[str, ...] | None = None,
    resolver_address: str | None = None,
    timeout: float = 5.0,
    use_tcp: bool = False,
    resolver=None,
) -> dict:
    """Look up DNS records for a hostname.

    ``record_types`` defaults to all supported types. ``resolver_address``
    is an optional DNS server IP (with optional ``:port``) to query
    instead of the system resolver. ``use_tcp`` sends queries over TCP
    instead of UDP, for networks that block UDP DNS. ``resolver`` lets
    tests inject a fake
    resolver object with a ``resolve(name, record_type)`` method, so the
    test suite never touches the network.

    Returns a dict with one entry per requested type under ``records``:
    either ``{"ttl": int, "values": [...]}`` or ``{"error": "..."}`` for a
    type with no records. Raises ``DnsLookupError`` for NXDOMAIN,
    timeouts and unreachable resolvers, and ``ValueError`` for invalid
    arguments.
    """
    hostname = validate_hostname(hostname)
    timeout = validate_timeout(timeout)

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(
            f"{hostname} is an IP address, not a hostname; "
            "reverse (PTR) lookups are not supported"
        )

    if record_types is None:
        requested = list(SUPPORTED_RECORD_TYPES)
    else:
        requested = []
        for record_type in record_types:
            normalized = str(record_type).upper()
            if normalized not in SUPPORTED_RECORD_TYPES:
                raise ValueError(
                    f"unsupported record type {record_type!r}; "
                    f"supported types: {', '.join(SUPPORTED_RECORD_TYPES)}"
                )
            if normalized not in requested:
                requested.append(normalized)
        if not requested:
            raise ValueError("at least one record type is required")

    if resolver is None:
        resolver = _make_resolver(resolver_address, timeout)
    resolver_label = resolver_address if resolver_address else "system default"

    records: dict[str, dict] = {}
    for record_type in requested:
        try:
            answer = resolver.resolve(hostname, record_type, tcp=use_tcp)
        except dns.resolver.NXDOMAIN:
            raise DnsLookupError(f"{hostname} does not exist (NXDOMAIN)") from None
        except dns.resolver.NoAnswer:
            records[record_type] = {"error": f"no {record_type} records"}
            continue
        except dns.exception.Timeout:
            hint = (
                ""
                if use_tcp
                else "; UDP DNS may be blocked on this network, "
                "try TCP mode (--tcp, or --dns-tcp with diagnose)"
            )
            raise DnsLookupError(
                f"DNS query for {hostname} timed out after {timeout:g} seconds"
                f"{hint}"
            ) from None
        except dns.resolver.NoNameservers:
            raise DnsLookupError(
                f"no DNS server could answer the query for {hostname} "
                f"(resolver: {resolver_label})"
            ) from None
        except dns.exception.DNSException as error:
            raise DnsLookupError(
                f"DNS query for {hostname} failed: {error}"
            ) from None

        records[record_type] = {
            "ttl": answer.rrset.ttl,
            "values": [_format_record(record_type, rdata) for rdata in answer],
        }

    found = any("values" in entry for entry in records.values())
    return {
        "hostname": hostname,
        "resolver": resolver_label,
        "transport": "tcp" if use_tcp else "udp",
        "records": records,
        "found": found,
    }
