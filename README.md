# Network Security Toolkit

[![Tests](https://github.com/aminh-cs/network-security-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/aminh-cs/network-security-toolkit/actions/workflows/tests.yml)

A Python command-line tool for everyday network diagnostics: classify an IP address or subnet, check whether a TCP port answers, look up DNS records, inspect a TLS certificate, or run all three checks against a hostname at once.

It started as a fundamentals project (IP analysis, subnet math, port ranges). The DNS and TLS commands came later, after I kept reaching for `dig` and `openssl s_client` while troubleshooting and wanted one small tool that answers the common questions and can be scripted.

## Commands

| Command | What it does |
|---|---|
| `ip` | Classify an IPv4/IPv6 address: private, global, loopback, link-local, multicast, reserved, and more |
| `subnet` | Network address, broadcast (IPv4), netmask, prefix length, address count |
| `port` | Classify a port number into its IANA range |
| `check` | Try one TCP connection to a host and port |
| `dns` | Look up A, AAAA, CNAME, MX, TXT and NS records, with TTLs |
| `tls` | Inspect a TLS certificate: issuer, names, expiry, hostname match |
| `diagnose` | DNS + TCP + TLS for one hostname, with a healthy/problems verdict |

Every command accepts `--json`. Exit codes are meant for scripts: `0` means success (for `check`, `dns`, `tls` and `diagnose`, that the target looks healthy), `1` means the check ran and found a problem, `2` means the arguments were invalid.

## Installation

Requires Python 3.11 or newer. The only runtime dependency is [dnspython](https://www.dnspython.org/), used for DNS record types the standard library cannot query.

```bash
git clone https://github.com/aminh-cs/network-security-toolkit.git
cd network-security-toolkit
python -m venv .venv
```

Activate the virtual environment (`.venv\Scripts\Activate.ps1` on Windows PowerShell, `source .venv/bin/activate` on Linux/macOS), then:

```bash
python -m pip install .
```

That installs a `network-toolkit` command. `python -m network_toolkit` works too.

## Usage

### Classify an IP address

```bash
network-toolkit ip 127.0.0.1
```

```text
address: 127.0.0.1
version: 4
scope: loopback
is_private: True
is_global: False
is_loopback: True
is_link_local: False
is_multicast: False
is_reserved: False
is_unspecified: False
```

The `scope` line is the one to read. Python's `ipaddress` module follows the IANA special-purpose registries, so its `is_private` is also true for loopback, link-local and documentation ranges. The scope names what the address actually is: `private (RFC 1918)`, `shared (carrier-grade NAT)`, `unique local (ULA)`, `documentation`, and so on.

### Analyze a subnet

```bash
network-toolkit subnet 192.168.1.0/24
network-toolkit subnet 2001:db8::/64
```

IPv6 has no broadcast address, so the IPv6 output says `broadcast: none` instead of printing the last address in the range under that name.

### Classify a port

```bash
network-toolkit port 443
```

```text
port: 443
category: well-known
```

| Range | Category |
|---|---|
| 0–1023 | Well-known |
| 1024–49151 | Registered |
| 49152–65535 | Dynamic/private |

### Check TCP connectivity

```bash
network-toolkit check example.com 443 --timeout 3
```

The result reports whether the connection succeeded, why it failed if it did not (refused, timeout, name resolution), and how long it took. A timeout does not prove a port is closed; a firewall dropping packets looks the same from here. The exit code is `1` when the host is unreachable.

### Look up DNS records

```bash
network-toolkit dns example.com
network-toolkit dns example.com --type MX --type TXT
network-toolkit dns example.com --resolver 1.1.1.1
```

All six record types are queried by default; `--type` narrows it down and can be repeated. `--resolver` takes a DNS server IP, optionally with a port (`127.0.0.1:5353`, `[::1]:5353`), and `--tcp` sends the queries over TCP for networks that block UDP DNS. A record type with no records is reported as such; a name that does not exist is an error.

Example output, captured against a local test DNS server:

```text
$ network-toolkit dns example.local --resolver 127.0.0.1:15353 --tcp
hostname: example.local
resolver: 127.0.0.1:15353
transport: tcp
records:
  A:
    ttl: 300
    values:
      - 192.0.2.10
      - 192.0.2.11
  AAAA:
    ttl: 300
    values:
      - 2001:db8::10
  CNAME:
    error: no CNAME records
  MX:
    ttl: 3600
    values:
      - 10 mail.example.local
  TXT:
    ttl: 600
    values:
      - v=spf1 -all
  NS:
    ttl: 86400
    values:
      - ns1.example.local
found: True
```

### Inspect a TLS certificate

```bash
network-toolkit tls example.com
network-toolkit tls mail.example.com --port 993
```

The check connects with full certificate verification first. If verification fails, it reconnects without verification so the certificate can still be shown and the failure explained, and the output says plainly that verification failed. Warnings cover expired certificates, certificates expiring within 30 days, hostname mismatches, and self-signed certificates. Verification uses the certifi CA bundle, because some Python installs (Windows virtual environments especially) have no usable CA store of their own and would reject every certificate. Set `SSL_CERT_FILE` to use a different bundle, for example a private CA.

Example output, captured against a local test server with a self-signed certificate:

```text
$ network-toolkit tls localhost --port 18443
host: localhost
port: 18443
protocol: TLSv1.3
cipher: TLS_AES_256_GCM_SHA384
verified: False
verification_error: self-signed certificate
subject:
  commonName: localhost
  organizationName: Local Test
issuer:
  commonName: localhost
  organizationName: Local Test
san_dns:
  - localhost
not_before: 2026-12-30T16:42:18+00:00
not_after: 2027-01-09T16:42:18+00:00
days_remaining: 9
hostname_matches: True
self_signed: True
warnings:
  - certificate verification failed: self-signed certificate
  - certificate expires in 9 day(s)
  - certificate is self-signed (subject equals issuer)
ok: False
```

### Diagnose a hostname

```bash
network-toolkit diagnose example.com
network-toolkit diagnose example.com --no-tls --port 22
```

Runs the DNS (A/AAAA), TCP and TLS checks and ends with `healthy: True/False` plus a `problems` list in plain language. One section failing does not hide the others. `--no-tls` skips the certificate check for services that do not speak TLS.

### JSON output

```bash
network-toolkit ip 8.8.8.8 --json
```

```json
{
  "address": "8.8.8.8",
  "version": 4,
  "scope": "global",
  "is_private": false,
  "is_global": true,
  "is_loopback": false,
  "is_link_local": false,
  "is_multicast": false,
  "is_reserved": false,
  "is_unspecified": false
}
```

## Run the tests

```bash
python -m pip install -e ".[dev]"
python -m pytest -v
```

124 tests. None of them touch the network: the DNS resolver and the TLS connection are mocked, and certificate analysis is tested as a pure function with a pinned clock. They cover NXDOMAIN, DNS timeouts, expired and expiring certificates, hostname mismatches including wildcards, invalid timeouts such as `--timeout inf`, exit codes, and the JSON shape.

## Project structure

```text
network-security-toolkit/
├── src/
│   └── network_toolkit/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── connectivity.py
│       ├── diagnose.py
│       ├── dns_lookup.py
│       ├── ip_utils.py
│       ├── ports.py
│       ├── subnet.py
│       ├── tls_check.py
│       └── validation.py
├── tests/
├── pyproject.toml
├── README.md
└── requirements.txt
```

## Limitations

- DNS answers come from one resolver's point of view. There is no DNSSEC validation, and no reverse (PTR) lookups.
- TLS revocation is not checked: no OCSP, no CRL. A revoked certificate that is otherwise valid will pass.
- Verification trusts the certifi bundle (or `SSL_CERT_FILE` when set), not the operating system's store, so a CA installed only in the OS store will not be trusted here.
- Certificate fields come from the standard library's parsed view, which has no serial number, fingerprint or signature algorithm, so the tool does not report them.
- Self-signed detection is the subject-equals-issuer heuristic. It catches the common case, not every hand-rolled chain.
- `check` makes one TCP connection attempt. It is a reachability probe, not a port scanner, and a single result says little about a filtered network.
- Port classification is by numeric range only. It says nothing about what is actually listening.

## Author

**Amin Heidari Pourafshar**

Computer Science graduate interested in cybersecurity, network security, and secure infrastructure.

GitHub: [aminh-cs](https://github.com/aminh-cs)
