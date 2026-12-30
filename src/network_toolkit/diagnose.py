"""Combined hostname diagnosis: DNS, TCP and TLS in one report."""

from .connectivity import check_tcp_connectivity
from .dns_lookup import DnsLookupError, lookup_dns
from .tls_check import TlsCheckError, check_tls
from .validation import validate_hostname, validate_port, validate_timeout


def diagnose_host(
    hostname: str,
    port: int = 443,
    timeout: float = 5.0,
    include_tls: bool = True,
    resolver_address: str | None = None,
    dns_use_tcp: bool = False,
) -> dict:
    """Run DNS, TCP and (optionally) TLS checks for one hostname.

    Each section either holds its check's result or an ``error`` message;
    one section failing never hides the others. ``healthy`` is True only
    when every section passed, and ``problems`` lists what failed in
    plain language, so the CLI exit code and the printed verdict agree.
    """
    hostname = validate_hostname(hostname)
    port = validate_port(port)
    timeout = validate_timeout(timeout)

    problems: list[str] = []

    try:
        dns_result = lookup_dns(
            hostname,
            record_types=["A", "AAAA"],
            resolver_address=resolver_address,
            timeout=timeout,
            use_tcp=dns_use_tcp,
        )
        if not dns_result["found"]:
            problems.append(f"DNS: no A or AAAA records for {hostname}")
    except DnsLookupError as error:
        dns_result = {"error": str(error)}
        problems.append(f"DNS: {error}")

    tcp_result = check_tcp_connectivity(hostname, port, timeout=timeout)
    if not tcp_result["reachable"]:
        problems.append(
            f"TCP: {hostname}:{port} not reachable ({tcp_result['status']})"
        )

    if include_tls:
        try:
            tls_result = check_tls(hostname, port=port, timeout=timeout)
            if not tls_result["ok"]:
                problems.extend(
                    f"TLS: {warning}" for warning in tls_result["warnings"]
                )
                if not tls_result["warnings"]:
                    problems.append("TLS: check did not pass")
        except TlsCheckError as error:
            tls_result = {"error": str(error)}
            problems.append(f"TLS: {error}")
    else:
        tls_result = {"skipped": True}

    return {
        "host": hostname,
        "port": port,
        "dns": dns_result,
        "tcp": tcp_result,
        "tls": tls_result,
        "healthy": not problems,
        "problems": problems,
    }
