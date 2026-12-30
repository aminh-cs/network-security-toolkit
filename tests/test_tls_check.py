"""TLS tests. Certificate analysis is tested as a pure function with a
pinned clock; connection handling is tested by mocking _connect, so no
test touches the network."""

import socket
import ssl
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from network_toolkit.tls_check import (
    TlsCheckError,
    _verified_context,
    analyze_certificate,
    check_tls,
    hostname_matches,
)

NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


def make_cert(
    subject_cn="example.com",
    issuer_cn="Test CA",
    san=("example.com", "www.example.com"),
    not_before="Dec  1 00:00:00 2026 GMT",
    not_after="Dec  1 00:00:00 2027 GMT",
):
    return {
        "subject": ((("commonName", subject_cn),),),
        "issuer": ((("commonName", issuer_cn),),),
        "subjectAltName": tuple(("DNS", name) for name in san),
        "notBefore": not_before,
        "notAfter": not_after,
    }


def test_analyze_valid_certificate():
    result = analyze_certificate(make_cert(), "example.com", NOW)

    assert result["subject"] == {"commonName": "example.com"}
    assert result["issuer"] == {"commonName": "Test CA"}
    assert result["san_dns"] == ["example.com", "www.example.com"]
    assert result["days_remaining"] == 336
    assert result["hostname_matches"] is True
    assert result["self_signed"] is False
    assert result["warnings"] == []


def test_analyze_expired_certificate():
    cert = make_cert(not_after="Dec  1 00:00:00 2026 GMT")
    result = analyze_certificate(cert, "example.com", NOW)

    assert result["days_remaining"] < 0
    assert any("expired" in warning for warning in result["warnings"])


def test_analyze_expiring_soon():
    cert = make_cert(not_after="Jan  9 00:00:00 2027 GMT")
    result = analyze_certificate(cert, "example.com", NOW)

    assert result["days_remaining"] == 10
    assert any("expires in 10 day" in warning for warning in result["warnings"])


def test_analyze_not_yet_valid():
    cert = make_cert(
        not_before="Jan  1 00:00:00 2027 GMT",
        not_after="Jan  1 00:00:00 2028 GMT",
    )
    result = analyze_certificate(cert, "example.com", NOW)

    assert any("not valid before" in warning for warning in result["warnings"])


def test_analyze_hostname_mismatch():
    result = analyze_certificate(make_cert(), "other.example.net", NOW)

    assert result["hostname_matches"] is False
    assert any("not valid for" in warning for warning in result["warnings"])


def test_analyze_self_signed():
    cert = make_cert(issuer_cn="example.com")
    result = analyze_certificate(cert, "example.com", NOW)

    assert result["self_signed"] is True
    assert any("self-signed" in warning for warning in result["warnings"])


def test_analyze_common_name_fallback_without_san():
    cert = make_cert(san=())
    result = analyze_certificate(cert, "example.com", NOW)
    assert result["hostname_matches"] is True


@pytest.mark.parametrize(
    "hostname,pattern,expected",
    [
        ("example.com", "example.com", True),
        ("www.example.com", "*.example.com", True),
        ("example.com", "*.example.com", False),
        ("a.b.example.com", "*.example.com", False),
        ("wwwexample.com", "*.example.com", False),
        ("WWW.EXAMPLE.COM", "*.example.com", True),
    ],
)
def test_hostname_matches(hostname, pattern, expected):
    assert hostname_matches(hostname, [pattern]) is expected


def test_check_tls_verified_ok():
    with patch(
        "network_toolkit.tls_check._connect",
        return_value=("TLSv1.3", "TLS_AES_256_GCM_SHA384", make_cert()),
    ):
        result = check_tls("example.com", now=NOW)

    assert result["verified"] is True
    assert result["verification_error"] is None
    assert result["protocol"] == "TLSv1.3"
    assert result["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert result["ok"] is True
    assert result["warnings"] == []


def test_check_tls_verification_failure_still_reports_certificate():
    error = ssl.SSLCertVerificationError("self-signed certificate")
    with patch(
        "network_toolkit.tls_check._connect",
        side_effect=[error, ("TLSv1.3", "TLS_AES_256_GCM_SHA384", make_cert())],
    ) as mock_connect:
        result = check_tls("example.com", now=NOW)

    assert mock_connect.call_count == 2  # verified attempt, then inspection
    assert result["verified"] is False
    assert result["ok"] is False
    assert result["subject"] == {"commonName": "example.com"}
    assert result["warnings"][0].startswith("certificate verification failed")


def test_check_tls_expired_certificate_not_ok():
    cert = make_cert(not_after="Dec  1 00:00:00 2026 GMT")
    with patch(
        "network_toolkit.tls_check._connect",
        return_value=("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", cert),
    ):
        result = check_tls("example.com", now=NOW)

    assert result["ok"] is False


@pytest.mark.parametrize(
    "side_effect,match",
    [
        (ConnectionRefusedError(), "refused"),
        (socket.timeout(), "timed out"),
        (socket.gaierror(), "could not resolve"),
        (ssl.SSLError("wrong version number"), "handshake"),
    ],
)
def test_check_tls_connection_failures(side_effect, match):
    with patch("network_toolkit.tls_check._connect", side_effect=side_effect):
        with pytest.raises(TlsCheckError, match=match):
            check_tls("example.com", now=NOW)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"hostname": "bad host!"},
        {"hostname": "example.com", "port": 0},
        {"hostname": "example.com", "port": 65536},
        {"hostname": "example.com", "timeout": float("inf")},
        {"hostname": "example.com", "timeout": float("nan")},
        {"hostname": "example.com", "timeout": 0},
    ],
)
def test_check_tls_invalid_arguments(kwargs):
    with pytest.raises((TypeError, ValueError)):
        check_tls(**kwargs)


def test_verified_context_uses_certifi_bundle(monkeypatch):
    # Some installs (Windows venvs) have no usable platform CA store,
    # so verification must use the certifi bundle explicitly.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    with patch(
        "network_toolkit.tls_check.certifi.where",
        return_value="/path/to/cacert.pem",
    ), patch(
        "network_toolkit.tls_check.ssl.create_default_context"
    ) as mock_context:
        _verified_context()

    mock_context.assert_called_once_with(cafile="/path/to/cacert.pem")


def test_verified_context_respects_ssl_cert_file(monkeypatch):
    # A user-supplied bundle (private CA) wins over certifi:
    # create_default_context() honours SSL_CERT_FILE on its own.
    monkeypatch.setenv("SSL_CERT_FILE", "/path/to/private-ca.pem")
    with patch(
        "network_toolkit.tls_check.certifi.where"
    ) as mock_where, patch(
        "network_toolkit.tls_check.ssl.create_default_context"
    ) as mock_context:
        _verified_context()

    mock_context.assert_called_once_with()
    mock_where.assert_not_called()
