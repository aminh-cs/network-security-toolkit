import pytest

from network_toolkit.cli import main
from unittest.mock import patch


def test_ip_command(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "ip", "192.168.1.10"],
    )

    main()

    captured = capsys.readouterr()

    assert "address: 192.168.1.10" in captured.out
    assert "version: 4" in captured.out
    assert "is_private: True" in captured.out


def test_subnet_command(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "subnet", "192.168.1.0/24"],
    )

    main()

    captured = capsys.readouterr()

    assert "network: 192.168.1.0" in captured.out
    assert "broadcast: 192.168.1.255" in captured.out
    assert "prefix_length: 24" in captured.out
    assert "num_addresses: 256" in captured.out


def test_invalid_ip_command(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "ip", "999.999.999.999"],
    )

    with pytest.raises(SystemExit):
        main()

    captured = capsys.readouterr()

    assert "does not appear to be an IPv4 or IPv6 address" in captured.err


def test_port_command(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "port", "443"],
    )

    main()

    captured = capsys.readouterr()

    assert "port: 443" in captured.out
    assert "category: well-known" in captured.out


def test_port_out_of_range(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "port", "65536"],
    )

    with pytest.raises(SystemExit):
        main()

    captured = capsys.readouterr()

    assert "port must be between 0 and 65535" in captured.err
def test_check_command(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "check", "127.0.0.1", "443"],
    )

    with patch(
        "network_toolkit.connectivity.socket.create_connection"
    ) as mock_connect:
        mock_connect.return_value.__enter__.return_value = None
        main()

    captured = capsys.readouterr()

    assert "host: 127.0.0.1" in captured.out
    assert "port: 443" in captured.out
    assert "reachable: True" in captured.out
    assert "status: connected" in captured.out


def test_check_invalid_port(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        ["network-toolkit", "check", "127.0.0.1", "65536"],
    )

    with pytest.raises(SystemExit):
        main()

    captured = capsys.readouterr()

    assert "port must be between 1 and 65535" in captured.err

def test_ip_command_json(capsys):
    import json

    exit_code = main(["ip", "192.168.1.10", "--json"])

    result = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert result["address"] == "192.168.1.10"
    assert result["scope"] == "private (RFC 1918)"


def test_subnet_ipv6_broadcast_none(capsys):
    exit_code = main(["subnet", "2001:db8::/64"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "broadcast: none" in captured.out


def test_check_unreachable_exit_code(capsys):
    with patch(
        "network_toolkit.connectivity.socket.create_connection",
        side_effect=ConnectionRefusedError,
    ):
        exit_code = main(["check", "127.0.0.1", "443"])

    assert exit_code == 1
    assert "reachable: False" in capsys.readouterr().out


def test_check_infinite_timeout_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "127.0.0.1", "443", "--timeout", "inf"])

    assert excinfo.value.code == 2
    assert "finite" in capsys.readouterr().err


def test_dns_command(capsys):
    fake_result = {
        "hostname": "example.com",
        "resolver": "system default",
        "transport": "udp",
        "records": {"A": {"ttl": 300, "values": ["192.0.2.10"]}},
        "found": True,
    }
    with patch("network_toolkit.cli.lookup_dns", return_value=fake_result):
        exit_code = main(["dns", "example.com", "--type", "A"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "192.0.2.10" in captured.out
    assert "ttl: 300" in captured.out


def test_dns_command_json_and_not_found(capsys):
    import json

    fake_result = {
        "hostname": "example.com",
        "resolver": "system default",
        "transport": "udp",
        "records": {"A": {"error": "no A records"}},
        "found": False,
    }
    with patch("network_toolkit.cli.lookup_dns", return_value=fake_result):
        exit_code = main(["dns", "example.com", "--json"])

    assert exit_code == 1
    assert json.loads(capsys.readouterr().out)["found"] is False


def test_dns_command_nxdomain_error(capsys):
    from network_toolkit.dns_lookup import DnsLookupError

    with patch(
        "network_toolkit.cli.lookup_dns",
        side_effect=DnsLookupError("nope.example.com does not exist (NXDOMAIN)"),
    ):
        exit_code = main(["dns", "nope.example.com"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "NXDOMAIN" in captured.err


def test_tls_command_ok_and_not_ok(capsys):
    ok_result = {"host": "example.com", "port": 443, "ok": True, "warnings": []}
    with patch("network_toolkit.cli.check_tls", return_value=ok_result):
        assert main(["tls", "example.com"]) == 0
    capsys.readouterr()

    bad_result = {"host": "example.com", "port": 443, "ok": False,
                  "warnings": ["certificate expired on 2026-12-01"]}
    with patch("network_toolkit.cli.check_tls", return_value=bad_result):
        assert main(["tls", "example.com"]) == 1
    assert "expired" in capsys.readouterr().out


def test_diagnose_command_exit_codes(capsys):
    healthy = {"host": "example.com", "healthy": True, "problems": []}
    with patch("network_toolkit.cli.diagnose_host", return_value=healthy):
        assert main(["diagnose", "example.com"]) == 0
    capsys.readouterr()

    unhealthy = {"host": "example.com", "healthy": False,
                 "problems": ["TCP: example.com:443 not reachable (timeout)"]}
    with patch("network_toolkit.cli.diagnose_host", return_value=unhealthy):
        assert main(["diagnose", "example.com"]) == 1
    assert "not reachable" in capsys.readouterr().out
