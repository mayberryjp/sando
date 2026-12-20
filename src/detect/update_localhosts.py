import json
import logging

from src.database.actions import insert_action
from src.database.configuration import get_local_network_cidrs
from src.database.localhosts import get_localhosts, insert_localhost_basic
from src.notifications.core import handle_alert
from src.utils.locallogging import log_error, log_info
from src.utils.network import get_broadcast_addresses, is_ip_in_range
from src.utils.synthetic_context import is_synthetic


def update_local_hosts(rows, config_dict):
    """
    Check for new IPs in the provided rows and add them to localhosts.db if necessary.
    Uses an in-memory list to avoid repeated database queries.
    Skip broadcast endpoints without discarding the real peer on the same flow.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting to update local hosts")
    # Connect to the localhosts database
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)

    try:

        broadcast_addresses = get_broadcast_addresses(LOCAL_NETWORKS)
        existing_localhosts = get_localhosts()
        if existing_localhosts is None:
            log_error(logger, "[ERROR] Failed to load local hosts")
            return False
        log_info(
            logger,
            f"[INFO] Loaded {len(existing_localhosts)} existing local hosts into memory",
        )

        for row in rows:
            for range_index in (
                0,
                1,
            ):  # Assuming the IP addresses are in the first two columns
                ip_address = row[range_index]

                if ip_address in broadcast_addresses:
                    continue

                # Check if the IP is within any of the allowed network ranges
                is_local = is_ip_in_range(ip_address, LOCAL_NETWORKS)

                if is_local and ip_address not in existing_localhosts:
                    # Add the new IP to localhosts.db
                    original_flow = json.dumps(row)  # Encode the original flow as JSON
                    if not is_synthetic():
                        insert_localhost_basic(ip_address, original_flow)

                    existing_localhosts.add(ip_address)  # Add to in-memory set
                    log_info(
                        logger, f"[INFO] Added new IP to localhosts.db: {ip_address}"
                    )

                    if not is_synthetic():
                        insert_action(
                            f"New host detected: Assign a description and category for {ip_address}"
                        )

                    message = f"New Host Detected: {ip_address}"

                    handle_alert(
                        config_dict,
                        "NewHostsDetection",
                        message,
                        ip_address,
                        row,
                        "New Host Detected",
                        "",
                        "",
                        f"{ip_address}_NewHostsDetection",
                    )

    except Exception as e:
        log_error(logger, f"[ERROR] Error in update_local_hosts: {e}")

    log_info(logger, "[INFO] Finished updating local hosts")
