from .validation import validate_port


def get_port_information(port: int) -> dict:
    """Return the IANA range category for a port number."""
    port = validate_port(port, allow_zero=True)

    if port <= 1023:
        category = "well-known"
    elif port <= 49151:
        category = "registered"
    else:
        category = "dynamic/private"

    return {
        "port": port,
        "category": category,
    }
