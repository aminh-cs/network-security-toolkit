"""DNS lookup tests. A fake resolver stands in for the network; the
record data itself is built with dnspython so formatting is exercised
for real."""

from types import SimpleNamespace

import dns.exception
import dns.rdata
import dns.resolver
import pytest

from network_toolkit.dns_lookup import DnsLookupError, lookup_dns


class FakeAnswer:
    def __init__(self, record_type, ttl, values):
        self.rrset = SimpleNamespace(ttl=ttl)
        self._records = [
            dns.rdata.from_text("IN", record_type, value) for value in values
        ]

    def __iter__(self):
        return iter(self._records)


class FakeResolver:
    """Maps record type -> FakeAnswer or exception instance."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def resolve(self, hostname, record_type, tcp=False):
        self.calls.append((hostname, record_type, tcp))
        outcome = self.answers[record_type]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def full_resolver():
    return FakeResolver(
        {
            "A": FakeAnswer("A", 300, ["192.0.2.10", "192.0.2.11"]),
            "AAAA": FakeAnswer("AAAA", 300, ["2001:db8::10"]),
            "CNAME": dns.resolver.NoAnswer(),
            "MX": FakeAnswer("MX", 3600, ["10 mail.example.com."]),
            "TXT": FakeAnswer("TXT", 600, ['"v=spf1 -all"']),
            "NS": FakeAnswer("NS", 86400, ["ns1.example.com."]),
        }
    )


def test_lookup_all_record_types():
    result = lookup_dns("example.com", resolver=full_resolver())

    assert result["hostname"] == "example.com"
    assert result["resolver"] == "system default"
    assert result["transport"] == "udp"
    assert result["found"] is True
    assert result["records"]["A"] == {
        "ttl": 300,
        "values": ["192.0.2.10", "192.0.2.11"],
    }
    assert result["records"]["AAAA"]["values"] == ["2001:db8::10"]
    assert result["records"]["MX"]["values"] == ["10 mail.example.com"]
    assert result["records"]["TXT"]["values"] == ["v=spf1 -all"]
    assert result["records"]["NS"]["values"] == ["ns1.example.com"]
    # A type with no records is reported, not raised.
    assert result["records"]["CNAME"] == {"error": "no CNAME records"}


def test_lookup_selected_types_only():
    resolver = full_resolver()
    result = lookup_dns(
        "example.com", record_types=["mx", "A", "mx"], resolver=resolver
    )

    assert list(result["records"]) == ["MX", "A"]  # normalized, deduplicated
    assert [call[1] for call in resolver.calls] == ["MX", "A"]


def test_lookup_no_records_at_all():
    resolver = FakeResolver({"A": dns.resolver.NoAnswer()})
    result = lookup_dns("example.com", record_types=["A"], resolver=resolver)

    assert result["found"] is False
    assert result["records"]["A"] == {"error": "no A records"}


def test_lookup_nxdomain():
    resolver = FakeResolver({"A": dns.resolver.NXDOMAIN()})
    with pytest.raises(DnsLookupError, match="does not exist"):
        lookup_dns("nope.example.com", record_types=["A"], resolver=resolver)


def test_lookup_timeout():
    resolver = FakeResolver({"A": dns.exception.Timeout()})
    with pytest.raises(DnsLookupError, match="timed out"):
        lookup_dns(
            "example.com", record_types=["A"], timeout=2, resolver=resolver
        )


def test_lookup_no_nameservers():
    resolver = FakeResolver({"A": dns.resolver.NoNameservers()})
    with pytest.raises(DnsLookupError, match="no DNS server"):
        lookup_dns("example.com", record_types=["A"], resolver=resolver)


def test_lookup_tcp_transport():
    resolver = full_resolver()
    result = lookup_dns(
        "example.com", record_types=["A"], use_tcp=True, resolver=resolver
    )

    assert result["transport"] == "tcp"
    assert resolver.calls == [("example.com", "A", True)]


def test_lookup_trailing_dot_is_stripped():
    resolver = full_resolver()
    result = lookup_dns("example.com.", record_types=["A"], resolver=resolver)
    assert result["hostname"] == "example.com"


@pytest.mark.parametrize(
    "hostname", ["", "  ", "bad host!", "-leading.com", "a..b", "x" * 64 + ".com"]
)
def test_lookup_invalid_hostname(hostname):
    with pytest.raises(ValueError):
        lookup_dns(hostname, resolver=full_resolver())


def test_lookup_ip_address_rejected():
    with pytest.raises(ValueError, match="IP address"):
        lookup_dns("192.0.2.1", resolver=full_resolver())


def test_lookup_unsupported_record_type():
    with pytest.raises(ValueError, match="unsupported record type"):
        lookup_dns("example.com", record_types=["SRV"], resolver=full_resolver())


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_lookup_invalid_timeout(timeout):
    with pytest.raises(ValueError):
        lookup_dns("example.com", timeout=timeout, resolver=full_resolver())


@pytest.mark.parametrize(
    "resolver_address", ["not-an-ip", "999.1.1.1", "1.1.1.1:abc", "1.1.1.1:0"]
)
def test_lookup_invalid_resolver_address(resolver_address):
    # No fake resolver: address parsing happens before any query is sent.
    with pytest.raises(ValueError):
        lookup_dns("example.com", resolver_address=resolver_address)


def test_lookup_timeout_over_udp_hints_at_tcp_mode():
    resolver = FakeResolver({"A": dns.exception.Timeout()})
    with pytest.raises(DnsLookupError, match="--dns-tcp"):
        lookup_dns("example.com", record_types=["A"], resolver=resolver)


def test_lookup_timeout_over_tcp_has_no_tcp_hint():
    resolver = FakeResolver({"A": dns.exception.Timeout()})
    with pytest.raises(DnsLookupError) as excinfo:
        lookup_dns(
            "example.com", record_types=["A"], use_tcp=True, resolver=resolver
        )

    assert "--tcp" not in str(excinfo.value)
