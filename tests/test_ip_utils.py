import pytest
from network_toolkit.ip_utils import get_ip_information


def test_private_ipv4_address():
    result = get_ip_information("192.168.1.10")

    assert result["address"] == "192.168.1.10"
    assert result["version"] == 4
    assert result["is_private"] is True
    assert result["is_loopback"] is False
    assert result["is_multicast"] is False
def test_public_ipv4_address():
    result = get_ip_information("8.8.8.8")

    assert result["address"] == "8.8.8.8"
    assert result["version"] == 4
    assert result["is_private"] is False
    assert result["is_global"] is True


def test_loopback_address():
    result = get_ip_information("127.0.0.1")

    assert result["address"] == "127.0.0.1"
    assert result["version"] == 4
    assert result["is_loopback"] is True


def test_ipv6_address():
    result = get_ip_information("2001:4860:4860::8888")

    assert result["address"] == "2001:4860:4860::8888"
    assert result["version"] == 6
    assert result["is_global"] is True


def test_multicast_address():
    result = get_ip_information("224.0.0.1")

    assert result["address"] == "224.0.0.1"
    assert result["version"] == 4
    assert result["is_multicast"] is True


def test_invalid_ip_address():
    with pytest.raises(ValueError):
        get_ip_information("not-an-ip-address")

@pytest.mark.parametrize(
    "address,scope",
    [
        ("192.168.1.10", "private (RFC 1918)"),
        ("10.0.0.5", "private (RFC 1918)"),
        ("172.16.0.1", "private (RFC 1918)"),
        ("8.8.8.8", "global"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("169.254.1.1", "link-local"),
        ("fe80::1", "link-local"),
        ("224.0.0.1", "multicast"),
        ("100.64.0.1", "shared (carrier-grade NAT)"),
        ("192.0.2.1", "documentation"),
        ("2001:db8::1", "documentation"),
        ("fd00::1", "unique local (ULA)"),
        ("240.0.0.1", "reserved"),
        ("0.0.0.0", "unspecified"),
    ],
)
def test_ip_scope(address, scope):
    assert get_ip_information(address)["scope"] == scope


def test_loopback_is_not_reported_as_private_scope():
    # is_private stays the registry flag (True for loopback); scope is
    # the honest label.
    result = get_ip_information("127.0.0.1")
    assert result["is_private"] is True
    assert result["scope"] == "loopback"
