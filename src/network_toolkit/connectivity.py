import socket
import time

from .validation import validate_port, validate_timeout


def check_tcp_connectivity(
    host: str,
    port: int,
    timeout: float = 3.0,
) -> dict:
    """Check whether a TCP connection can be established.

    A failure is reported in the result (``reachable`` is False and
    ``status`` says why) rather than raised, because "the port did not
    answer" is a normal diagnostic outcome. Invalid arguments still
    raise ``TypeError``/``ValueError``.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    host = host.strip()
    port = validate_port(port)
    timeout = validate_timeout(timeout)

    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {
                "host": host,
                "port": port,
                "reachable": True,
                "status": "connected",
                "response_time_ms": round((time.monotonic() - started) * 1000, 1),
            }
    except socket.timeout:
        status = "timeout"
    except ConnectionRefusedError:
        status = "connection refused"
    except socket.gaierror:
        status = "name resolution failed"
    except OSError as error:
        status = f"connection failed: {error}"

    return {
        "host": host,
        "port": port,
        "reachable": False,
        "status": status,
        "response_time_ms": round((time.monotonic() - started) * 1000, 1),
    }
