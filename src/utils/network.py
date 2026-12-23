import ipaddress
import logging

from src.utils.locallogging import log_error, log_info, log_warn


def normalize_flow_direction(flow):
    """Return a higher-to-lower-port TCP/UDP flow without modifying the input."""
    src_ip, dst_ip, src_port, dst_port, protocol = flow[:5]
    if protocol in (6, 17) and src_port < dst_port:
        return [dst_ip, src_ip, dst_port, src_port, *flow[4:]]
    return flow


def is_ip_in_range(ip, ranges):
    """Check if an IP address is within the specified ranges."""
    logger = logging.getLogger(__name__)
    try:
        for ip_range in ranges:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(ip_range):
                return True
        return False
    except ValueError as e:
        log_error(logger, f"[ERROR] Invalid IP address or range: {e}")
        return False


def ip_network_to_range(network):
    logger = logging.getLogger(__name__)
    """
    Convert a CIDR network to start and end IP addresses as integers.

    Args:
        network (str): Network in CIDR notation (e.g., '192.168.1.0/24' or '2001:db8::/32')

    Returns:
        tuple: (start_ip, end_ip, netmask) as integers
    """
    try:
        net = ipaddress.ip_network(network, strict=False)
        start_ip = int(net.network_address)
        end_ip = int(net.broadcast_address)
        netmask = int(net.netmask)

        return start_ip, end_ip, netmask
    except Exception as e:
        log_warn(logger, f"[WARN] Invalid network format {network}: {e}")
        return None, None, None


def ip_to_int(ip_addr, ip_version=None):
    """Convert an IP to an integer, optionally restricting the address family."""
    try:
        address = ipaddress.ip_address(ip_addr)
        if ip_version is not None and address.version != ip_version:
            return None
        return int(address)
    except (ValueError, TypeError):
        return None


def encode_ip_number(value, ip_version):
    """Preserve IPv4 integers; encode IPv6 as sortable, lossless SQLite text."""
    value = int(value)
    return f"v6:{value:032x}" if ip_version == 6 else value


def decode_ip_number(value):
    return (
        int(value[3:], 16)
        if isinstance(value, str) and value.startswith("v6:")
        else int(value)
    )


def decode_network_range(network, start_ip, end_ip, netmask, *, source):
    """Reject a corrupt reference row rather than returning a partial snapshot."""
    try:
        net = ipaddress.ip_network(network)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"Invalid {source} record network={network!r}, "
            f"field=network, value={network!r}: {exc}"
        ) from exc

    decoded = []
    for field, value, expected in (
        ("start_ip", start_ip, (int(net.network_address),)),
        ("end_ip", end_ip, (int(net.broadcast_address),)),
        ("netmask", netmask, (net.prefixlen, int(net.netmask))),
    ):
        try:
            if not isinstance(value, (int, str)):
                raise ValueError("expected an integer or encoded IP number")
            number = decode_ip_number(value)
            if number not in expected:
                raise ValueError("value does not match the CIDR")
        except (ValueError, TypeError) as exc:
            raise ValueError(
                f"Invalid {source} record network={network!r}, "
                f"field={field}, value={value!r}: {exc}"
            ) from exc
        decoded.append(number)
    return (network, *decoded)


def encode_network_range(network, start_ip, end_ip, netmask):
    version = ipaddress.ip_network(network, strict=False).version
    return (
        network,
        encode_ip_number(start_ip, version),
        encode_ip_number(end_ip, version),
        encode_ip_number(netmask, version),
    )


def get_usable_ips(networks):
    """
    Get a list of all usable IP addresses for multiple network ranges.

    Args:
        networks (list): A list of networks in CIDR notation (e.g., ['192.168.1.0/24', '10.0.0.0/8']).

    Returns:
        dict: A dictionary where the keys are the networks and the values are lists of usable IP addresses.
    """
    logger = logging.getLogger(__name__)
    results = {}

    for network in networks:
        try:
            net = ipaddress.ip_network(network, strict=False)
            # Exclude the network address and broadcast address
            usable_ips = [str(ip) for ip in net.hosts()]
            results[network] = usable_ips
            log_info(
                logger,
                f"[INFO] Found {len(usable_ips)} usable IPs in network {network}",
            )
        except ValueError as e:
            log_error(logger, f"[ERROR] Invalid network format {network}: {e}")
            results[network] = []

    return results


def get_broadcast_addresses(network_cidrs):
    """Return IPv4 broadcasts without treating /31 or /32 hosts as broadcasts."""
    addresses = {"255.255.255.255"}
    for cidr in network_cidrs:
        network = ipaddress.ip_network(cidr, strict=False)
        if network.version == 4 and network.prefixlen < 31:
            addresses.add(str(network.broadcast_address))
    return addresses


def calculate_broadcast(network_cidr):
    """
    Calculate broadcast address from CIDR notation.

    Args:
        network_cidr (str): Network in CIDR notation (e.g., '192.168.1.0/24')

    Returns:
        str: Broadcast address or None if invalid input

    Example:
        >>> calculate_broadcast('192.168.1.0/24')
        '192.168.1.255'
        >>> calculate_broadcast('10.0.0.0/8')
        '10.255.255.255'
    """
    logger = logging.getLogger(__name__)
    try:
        # Parse CIDR notation
        network = ipaddress.ip_network(network_cidr, strict=False)
        broadcast = str(network.broadcast_address)

        # log_info(logger, f"[INFO] Calculated broadcast {broadcast} for network {network_cidr}")
        return broadcast

    except ValueError as e:
        log_error(logger, f"[ERROR] Invalid CIDR format {network_cidr}: {e}")
        return None
    except Exception as e:
        log_error(logger, f"[ERROR] Failed to calculate broadcast address: {e}")
        return None
