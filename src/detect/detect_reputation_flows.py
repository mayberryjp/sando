import ipaddress
import logging
from bisect import bisect_right

from src.database.configuration import get_local_network_cidrs, get_other_networks
from src.notifications.core import handle_alert
from src.utils.locallogging import log_info
from src.utils.network import ip_to_int, is_ip_in_range


def detect_reputation_flows(rows, config_dict, reputation_data):
    """
    Detect flows where a local IP communicates with an IP on the reputation list.
    Destinations within OtherNetworks are excluded.

    Args:
        rows: List of flow records.
        config_dict: Dictionary containing configuration settings.
        reputation_data: Preprocessed reputation list data.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Started detecting reputationlist destinations")
    # Pre-process reputation data into ranges, one sorted index per IP version
    reputation_ranges = {4: [], 6: []}
    for entry in reputation_data:
        if len(entry) >= 4:  # Ensure entry has at least 4 elements
            network, start_ip, end_ip, netmask = entry[:4]
            version = ipaddress.ip_network(network).version
            reputation_ranges[version].append((start_ip, end_ip, network))

    reputation_index = {}
    for version, ranges in reputation_ranges.items():
        ranges.sort()
        # Highest end seen up to each position, so that the walk back from the
        # closest start stops as soon as no earlier (wider) range can match.
        highest_end = []
        for _, end_ip, _ in ranges:
            highest_end.append(max(end_ip, highest_end[-1]) if highest_end else end_ip)
        reputation_index[version] = ([r[0] for r in ranges], highest_end, ranges)

    def find_match(ip_int, version):
        """Find if an IP is in the reputation list."""
        if not ip_int:
            return (False, None)

        starts, highest_end, ranges = reputation_index[version]
        position = bisect_right(starts, ip_int) - 1
        while position >= 0 and highest_end[position] >= ip_int:
            start_ip, end_ip, network = ranges[position]
            if start_ip <= ip_int <= end_ip:
                return (True, network)
            position -= 1

        return (False, None)

    # Get local networks from the configuration
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)
    OTHER_NETWORKS = [
        ipaddress.ip_network(network, strict=False)
        for _, network in get_other_networks(config_dict)
    ]

    # Process rows
    total = len(rows)
    matches = 0
    for index, row in enumerate(rows, 1):
        src_ip, dst_ip, src_port, dst_port, protocol, *_ = row

        # Convert IPs to integers
        src_ip_int = ip_to_int(src_ip)
        dst_ip_int = ip_to_int(dst_ip)

        if not src_ip_int or not dst_ip_int:
            continue

        if is_ip_in_range(dst_ip, OTHER_NETWORKS):
            continue

        # Check if src_ip or dst_ip is in LOCAL_NETWORKS
        is_src_local = is_ip_in_range(src_ip, LOCAL_NETWORKS)

        (reputation_match, match_network) = find_match(
            dst_ip_int, ipaddress.ip_address(dst_ip).version
        )

        # If src_ip is local, check dst_ip against the reputation list
        if is_src_local and reputation_match:
            matches += 1
            log_info(
                logger,
                f"[INFO] Flow involves an IP on the reputation list: {src_ip} -> {dst_ip} ({match_network})",
            )

            message = (
                f"Flow involves an IP on the reputation list:\n"
                f"Source IP: {src_ip}\n"
                f"Destination IP: {dst_ip}\n"
                f"Match Network: {match_network}"
            )

            alert_id = f"{src_ip}_{dst_ip}_{protocol}_ReputationListDetection"

            handle_alert(
                config_dict,
                "ReputationListDetection",
                message,
                src_ip,
                row,
                "Flow involves an IP on the reputation list",
                dst_ip,
                match_network,
                alert_id,
            )

    log_info(
        logger,
        f"[INFO] Completed reputation flow processing. Found {matches} matches in {total} flows",
    )
