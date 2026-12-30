"""TLS connection and certificate inspection.

The check first connects with full certificate verification. If
verification fails, it connects again without verification so the
certificate can still be shown and the failure explained (expired,
self-signed, wrong hostname) instead of hidden behind one error line.
The result always says plainly whether verification passed.

Certificate fields come from ``SSLSocket.getpeercert()``, the standard
library's parsed view. That view has no serial number, fingerprint or
signature algorithm, so this tool does not report them.

Verification uses the certifi CA bundle rather than the platform store:
some Python installs (notably Windows virtual environments) have no
usable CA bundle of their own and reject every certificate with
"unable to get local issuer certificate". Setting the ``SSL_CERT_FILE``
environment variable still overrides the bundle, for private CAs.
"""

import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone

import certifi

from .validation import validate_hostname, validate_port, validate_timeout

# Warn when a certificate has this many days or fewer left.
EXPIRING_SOON_DAYS = 30

_CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"


class TlsCheckError(Exception):
    """A TLS check failed before a certificate could be inspected."""


def _flatten_name(name_tuples) -> dict:
    """Turn getpeercert()'s subject/issuer tuples into a flat dict."""
    flattened = {}
    for relative_distinguished_name in name_tuples or ():
        for key, value in relative_distinguished_name:
            flattened[key] = value
    return flattened


def _parse_cert_date(value: str) -> datetime:
    return datetime.strptime(value, _CERT_DATE_FORMAT).replace(
        tzinfo=timezone.utc
    )


def hostname_matches(hostname: str, dns_names: list[str]) -> bool:
    """Check a hostname against certificate DNS names.

    A wildcard such as ``*.example.com`` matches exactly one label:
    ``www.example.com`` yes, ``example.com`` and ``a.b.example.com`` no.
    """
    hostname = hostname.lower()
    for pattern in dns_names:
        pattern = pattern.lower()
        if pattern == hostname:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if hostname.endswith(suffix):
                leftmost = hostname[: -len(suffix)]
                if leftmost and "." not in leftmost:
                    return True
    return False


def analyze_certificate(cert: dict, hostname: str, now: datetime) -> dict:
    """Extract report fields and warnings from a getpeercert() dict.

    Pure function: ``now`` is passed in so tests can pin the clock.
    """
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    san_dns = [
        value
        for kind, value in cert.get("subjectAltName", ())
        if kind == "DNS"
    ]
    # Old certificates may carry the hostname only in the common name.
    names_to_check = san_dns or (
        [subject["commonName"]] if "commonName" in subject else []
    )

    not_before = _parse_cert_date(cert["notBefore"])
    not_after = _parse_cert_date(cert["notAfter"])
    days_remaining = int((not_after - now).total_seconds() // 86400)
    matches = hostname_matches(hostname, names_to_check)
    self_signed = bool(subject) and subject == issuer

    warnings = []
    if now > not_after:
        warnings.append(
            f"certificate expired on {not_after.date().isoformat()}"
        )
    elif now < not_before:
        warnings.append(
            f"certificate is not valid before {not_before.date().isoformat()}"
        )
    elif days_remaining <= EXPIRING_SOON_DAYS:
        warnings.append(f"certificate expires in {days_remaining} day(s)")
    if not matches:
        warnings.append(
            f"certificate is not valid for {hostname} "
            f"(names: {', '.join(names_to_check) or 'none'})"
        )
    if self_signed:
        warnings.append("certificate is self-signed (subject equals issuer)")

    return {
        "subject": subject,
        "issuer": issuer,
        "san_dns": san_dns,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "hostname_matches": matches,
        "self_signed": self_signed,
        "warnings": warnings,
    }


def _decode_der_certificate(der_cert: bytes) -> dict:
    """Parse a binary certificate into getpeercert()'s dict shape.

    Needed on the unverified path: with verification off, getpeercert()
    returns an empty dict. Decoding via a temporary PEM file and the
    standard library's private ``_test_decode_cert`` helper is the only
    stdlib way to parse it without a third-party package. Returns an
    empty dict if parsing is unavailable or fails.
    """
    pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w") as pem_file:
            pem_file.write(pem_cert)
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except (OSError, ssl.SSLError, AttributeError):
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _verified_context() -> ssl.SSLContext:
    """Build the verifying TLS context.

    ``SSL_CERT_FILE``, when set, wins: ``create_default_context()``
    honours it, which is how a private CA bundle is supplied. Otherwise
    the certifi bundle is used, because the platform store is missing
    or empty on some installs and verification would fail for every
    certificate, valid or not.
    """
    if os.environ.get("SSL_CERT_FILE"):
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


def _connect(hostname: str, port: int, timeout: float, context: ssl.SSLContext):
    """Open one TLS connection; return (protocol, cipher, cert dict)."""
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cipher = tls_sock.cipher() or (None, None, None)
            cert = tls_sock.getpeercert()
            if not cert:
                der_cert = tls_sock.getpeercert(binary_form=True)
                if der_cert:
                    cert = _decode_der_certificate(der_cert)
            return tls_sock.version(), cipher[0], cert


def check_tls(
    hostname: str,
    port: int = 443,
    timeout: float = 5.0,
    now: datetime | None = None,
) -> dict:
    """Inspect the TLS service at ``hostname:port``.

    Returns protocol, cipher, certificate details, whether verification
    passed, and a warnings list. ``ok`` is True only when verification
    passed, the hostname matches, and the certificate is currently valid
    (expiring soon still counts as ok, with a warning). Connection and
    handshake failures raise ``TlsCheckError``.
    """
    hostname = validate_hostname(hostname)
    port = validate_port(port)
    timeout = validate_timeout(timeout)
    if now is None:
        now = datetime.now(timezone.utc)

    verified = True
    verification_error = None
    try:
        protocol, cipher, cert = _connect(
            hostname, port, timeout, _verified_context()
        )
    except ssl.SSLCertVerificationError as error:
        # Reconnect without verification purely to inspect and explain
        # the certificate; the result still reports verified=False.
        verified = False
        verification_error = getattr(error, "verify_message", None) or str(error)
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            protocol, cipher, cert = _connect(
                hostname, port, timeout, unverified
            )
        except (OSError, ssl.SSLError) as retry_error:
            raise TlsCheckError(
                f"TLS connection to {hostname}:{port} failed: {retry_error}"
            ) from None
    except socket.timeout:
        raise TlsCheckError(
            f"connection to {hostname}:{port} timed out after {timeout:g} seconds"
        ) from None
    except ConnectionRefusedError:
        raise TlsCheckError(
            f"connection to {hostname}:{port} was refused"
        ) from None
    except socket.gaierror:
        raise TlsCheckError(f"could not resolve {hostname}") from None
    except ssl.SSLError as error:
        raise TlsCheckError(
            f"TLS handshake with {hostname}:{port} failed: {error}"
        ) from None
    except OSError as error:
        raise TlsCheckError(
            f"connection to {hostname}:{port} failed: {error}"
        ) from None

    if not cert:
        raise TlsCheckError(
            f"{hostname}:{port} did not present a readable certificate"
        )
    analysis = analyze_certificate(cert, hostname, now)
    warnings = list(analysis.pop("warnings"))
    if not verified:
        warnings.insert(0, f"certificate verification failed: {verification_error}")

    currently_valid = not any(
        warning.startswith(("certificate expired", "certificate is not valid before"))
        for warning in warnings
    )
    ok = verified and analysis["hostname_matches"] and currently_valid

    return {
        "host": hostname,
        "port": port,
        "protocol": protocol,
        "cipher": cipher,
        "verified": verified,
        "verification_error": verification_error,
        **analysis,
        "warnings": warnings,
        "ok": ok,
    }

