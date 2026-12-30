import ipaddress


def get_subnet_information(network: str) -> dict:
    """Return information about an IPv4 or IPv6 network.

    IPv6 has no broadcast address, so ``broadcast`` is ``None`` for IPv6
    networks instead of the last address in the range, which the standard
    library reports under that name but no IPv6 host would ever use.
    """
    subnet = ipaddress.ip_network(network, strict=False)

    return {
        "network": str(subnet.network_address),
        "cidr": str(subnet),
        "broadcast": (
            str(subnet.broadcast_address) if subnet.version == 4 else None
        ),
        "netmask": str(subnet.netmask),
        "prefix_length": subnet.prefixlen,
        "num_addresses": subnet.num_addresses,
        "version": subnet.version,
    }
