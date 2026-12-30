"""Shared input validation for the toolkit commands.

Every public function in this package validates its own inputs and raises
``TypeError`` or ``ValueError`` with a plain message, so the CLI can turn
bad input into a clean usage error instead of a traceback.
"""

import math
import re

# One DNS label: letters, digits, hyphens and underscores (underscores are
# not valid in hostnames proper, but they appear in names people really
# query, such as _dmarc.example.com, so they are allowed here).
_LABEL = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$")


def validate_timeout(timeout: float) -> float:
    """Return ``timeout`` if it is a finite, positive number of seconds.

    ``float("inf")`` and ``float("nan")`` are rejected explicitly: passing
    them to a socket raises ``OverflowError``/``ValueError`` from deep
    inside the standard library, which is exactly the traceback this
    check exists to prevent.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be a number of seconds")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than 0")
    return float(timeout)


def validate_port(port: int, *, allow_zero: bool = False) -> int:
    """Return ``port`` if it is an integer in the valid TCP/UDP range."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise TypeError("port must be an integer")
    lowest = 0 if allow_zero else 1
    if not lowest <= port <= 65535:
        raise ValueError(f"port must be between {lowest} and 65535")
    return port


def validate_hostname(hostname: str) -> str:
    """Return ``hostname`` stripped of whitespace and any trailing dot.

    Raises ``ValueError`` for empty names, names longer than 253
    characters, labels longer than 63 characters, and labels containing
    characters other than letters, digits, hyphens and underscores.
    """
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("hostname must be a non-empty string")

    name = hostname.strip().rstrip(".")
    if not name:
        raise ValueError("hostname must be a non-empty string")
    if len(name) > 253:
        raise ValueError("hostname must be at most 253 characters")

    for label in name.split("."):
        if not 1 <= len(label) <= 63:
            raise ValueError(
                "each part of the hostname must be between 1 and 63 characters"
            )
        if not _LABEL.match(label):
            raise ValueError(
                f"invalid hostname label {label!r}: use letters, digits, "
                "hyphens and underscores, not starting or ending with a hyphen"
            )

    return name
