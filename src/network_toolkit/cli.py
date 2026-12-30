"""Command-line interface.

Exit codes: 0 means the command succeeded (and, for check/dns/tls/
diagnose, that the target looks healthy); 1 means the check ran but
found a problem; 2 means the arguments were invalid. That makes every
command safe to use in scripts.
"""

import argparse
import json
import sys

from .connectivity import check_tcp_connectivity
from .diagnose import diagnose_host
from .dns_lookup import SUPPORTED_RECORD_TYPES, DnsLookupError, lookup_dns
from .ip_utils import get_ip_information
from .ports import get_port_information
from .subnet import get_subnet_information
from .tls_check import TlsCheckError, check_tls


def _format_value(value) -> str:
    if value is None:
        return "none"
    return str(value)


def _print_result(result: dict, indent: int = 0) -> None:
    """Print a result dict as indented ``key: value`` lines."""
    prefix = "  " * indent
    for key, value in result.items():
        if isinstance(value, dict):
            print(f"{prefix}{key}:")
            _print_result(value, indent + 1)
        elif isinstance(value, list):
            if not value:
                print(f"{prefix}{key}: none")
            elif all(not isinstance(item, (dict, list)) for item in value):
                print(f"{prefix}{key}:")
                for item in value:
                    print(f"{prefix}  - {_format_value(item)}")
            else:
                print(f"{prefix}{key}:")
                for item in value:
                    _print_result(item, indent + 1)
                    print(f"{prefix}  ---")
        else:
            print(f"{prefix}{key}: {_format_value(value)}")


def _emit(result: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        _print_result(result)


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the result as JSON instead of text",
    )


def _add_timeout_option(parser: argparse.ArgumentParser, default: float) -> None:
    parser.add_argument(
        "--timeout",
        type=float,
        default=default,
        help=f"timeout in seconds (default: {default:g})",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-toolkit",
        description=(
            "Network diagnostics: IP and subnet analysis, port "
            "classification, TCP connectivity, DNS lookups, TLS "
            "certificate checks, and a combined host diagnosis."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    ip_parser = subparsers.add_parser("ip", help="Classify an IP address")
    ip_parser.add_argument("address", help="IPv4 or IPv6 address")
    _add_common_options(ip_parser)

    subnet_parser = subparsers.add_parser("subnet", help="Analyze a subnet")
    subnet_parser.add_argument(
        "network", help="IPv4 or IPv6 network in CIDR notation"
    )
    _add_common_options(subnet_parser)

    port_parser = subparsers.add_parser("port", help="Classify a port number")
    port_parser.add_argument(
        "port", type=int, help="Port number from 0 to 65535"
    )
    _add_common_options(port_parser)

    check_parser = subparsers.add_parser(
        "check", help="Check TCP connectivity to a host and port"
    )
    check_parser.add_argument("host", help="Hostname or IP address")
    check_parser.add_argument("port", type=int, help="TCP port number")
    _add_timeout_option(check_parser, 3.0)
    _add_common_options(check_parser)

    dns_parser = subparsers.add_parser(
        "dns", help="Look up DNS records for a hostname"
    )
    dns_parser.add_argument("hostname", help="Hostname to look up")
    dns_parser.add_argument(
        "--type",
        dest="record_types",
        action="append",
        metavar="TYPE",
        help=(
            "record type to query, repeatable "
            f"({', '.join(SUPPORTED_RECORD_TYPES)}); default: all"
        ),
    )
    dns_parser.add_argument(
        "--resolver",
        metavar="IP[:PORT]",
        help="DNS server to query instead of the system resolver",
    )
    dns_parser.add_argument(
        "--tcp",
        action="store_true",
        help="send DNS queries over TCP instead of UDP",
    )
    _add_timeout_option(dns_parser, 5.0)
    _add_common_options(dns_parser)

    tls_parser = subparsers.add_parser(
        "tls", help="Inspect the TLS certificate of a host"
    )
    tls_parser.add_argument("hostname", help="Hostname to connect to")
    tls_parser.add_argument(
        "--port", type=int, default=443, help="TCP port (default: 443)"
    )
    _add_timeout_option(tls_parser, 5.0)
    _add_common_options(tls_parser)

    diagnose_parser = subparsers.add_parser(
        "diagnose",
        help="Combined DNS + TCP + TLS diagnosis for a hostname",
    )
    diagnose_parser.add_argument("hostname", help="Hostname to diagnose")
    diagnose_parser.add_argument(
        "--port", type=int, default=443, help="TCP port (default: 443)"
    )
    diagnose_parser.add_argument(
        "--no-tls",
        action="store_true",
        help="skip the TLS check (for non-TLS services)",
    )
    diagnose_parser.add_argument(
        "--resolver",
        metavar="IP[:PORT]",
        help="DNS server to query instead of the system resolver",
    )
    diagnose_parser.add_argument(
        "--dns-tcp",
        action="store_true",
        help="send DNS queries over TCP instead of UDP",
    )
    _add_timeout_option(diagnose_parser, 5.0)
    _add_common_options(diagnose_parser)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ip":
            result = get_ip_information(args.address)
            exit_code = 0
        elif args.command == "subnet":
            result = get_subnet_information(args.network)
            exit_code = 0
        elif args.command == "port":
            result = get_port_information(args.port)
            exit_code = 0
        elif args.command == "check":
            result = check_tcp_connectivity(
                args.host, args.port, timeout=args.timeout
            )
            exit_code = 0 if result["reachable"] else 1
        elif args.command == "dns":
            result = lookup_dns(
                args.hostname,
                record_types=args.record_types,
                resolver_address=args.resolver,
                timeout=args.timeout,
                use_tcp=args.tcp,
            )
            exit_code = 0 if result["found"] else 1
        elif args.command == "tls":
            result = check_tls(
                args.hostname, port=args.port, timeout=args.timeout
            )
            exit_code = 0 if result["ok"] else 1
        else:  # diagnose
            result = diagnose_host(
                args.hostname,
                port=args.port,
                timeout=args.timeout,
                include_tls=not args.no_tls,
                resolver_address=args.resolver,
                dns_use_tcp=args.dns_tcp,
            )
            exit_code = 0 if result["healthy"] else 1
    except (DnsLookupError, TlsCheckError) as error:
        if args.json:
            print(
                json.dumps({"error": str(error)}, indent=2, allow_nan=False)
            )
        else:
            print(f"error: {error}", file=sys.stderr)
        return 1
    except (TypeError, ValueError) as error:
        parser.error(str(error))
        return 2  # unreachable: parser.error exits; keeps type checkers calm

    _emit(result, args.json)
    return exit_code
