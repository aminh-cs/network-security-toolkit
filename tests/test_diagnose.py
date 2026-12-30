"""Combined diagnosis tests; each section's check is mocked."""

from unittest.mock import patch

from network_toolkit.diagnose import diagnose_host
from network_toolkit.dns_lookup import DnsLookupError
from network_toolkit.tls_check import TlsCheckError

DNS_OK = {"hostname": "example.com", "found": True, "records": {}}
TCP_OK = {"host": "example.com", "port": 443, "reachable": True,
          "status": "connected"}
TLS_OK = {"host": "example.com", "port": 443, "ok": True, "warnings": []}


def run_diagnose(dns=DNS_OK, tcp=TCP_OK, tls=TLS_OK, **kwargs):
    with patch("network_toolkit.diagnose.lookup_dns", side_effect=_outcome(dns)), \
         patch("network_toolkit.diagnose.check_tcp_connectivity",
               side_effect=_outcome(tcp)), \
         patch("network_toolkit.diagnose.check_tls", side_effect=_outcome(tls)):
        return diagnose_host("example.com", **kwargs)


def _outcome(value):
    if isinstance(value, Exception):
        return value
    return lambda *args, **kwargs: value


def test_diagnose_healthy():
    result = run_diagnose()

    assert result["healthy"] is True
    assert result["problems"] == []
    assert result["dns"]["found"] is True
    assert result["tcp"]["reachable"] is True
    assert result["tls"]["ok"] is True


def test_diagnose_dns_failure():
    result = run_diagnose(dns=DnsLookupError("example.com does not exist (NXDOMAIN)"))

    assert result["healthy"] is False
    assert "error" in result["dns"]
    assert any(problem.startswith("DNS:") for problem in result["problems"])
    # Other sections still ran.
    assert result["tcp"]["reachable"] is True


def test_diagnose_no_address_records():
    result = run_diagnose(dns={"hostname": "example.com", "found": False,
                               "records": {}})

    assert result["healthy"] is False
    assert any("no A or AAAA" in problem for problem in result["problems"])


def test_diagnose_tcp_unreachable():
    tcp = {"host": "example.com", "port": 443, "reachable": False,
           "status": "connection refused"}
    result = run_diagnose(tcp=tcp)

    assert result["healthy"] is False
    assert any(problem.startswith("TCP:") for problem in result["problems"])


def test_diagnose_tls_problems_listed():
    tls = {"host": "example.com", "port": 443, "ok": False,
           "warnings": ["certificate expired on 2026-12-01"]}
    result = run_diagnose(tls=tls)

    assert result["healthy"] is False
    assert "TLS: certificate expired on 2026-12-01" in result["problems"]


def test_diagnose_tls_connection_failure():
    result = run_diagnose(tls=TlsCheckError("connection was refused"))

    assert result["healthy"] is False
    assert "error" in result["tls"]


def test_diagnose_without_tls():
    result = run_diagnose(include_tls=False)

    assert result["healthy"] is True
    assert result["tls"] == {"skipped": True}
