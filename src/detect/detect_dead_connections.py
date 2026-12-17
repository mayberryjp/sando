import logging

from src.database.allflows import (
    get_dead_connections_from_database,
    update_tag_to_allflows,
)
from src.database.configuration import get_local_network_cidrs
from src.notifications.core import handle_alert
from src.utils.locallogging import log_error, log_info


def detect_dead_connections(config_dict):
    """
    Detect normalized local-source TCP groups with more than two recorded
    packets and no reverse packets on any member. Candidates must have been
    seen within seven days; reverse lookups cover all retained history. Source
    ports must exceed destination ports after normalization but are not part
    of the grouping.

    Args:
        config_dict: Dictionary containing configuration settings
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Started detecting unresponsive destinations")

    # Get local networks from the configuration
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)
    dead_connections = get_dead_connections_from_database(LOCAL_NETWORKS)
    # ignorelist_entries = get_ignorelist()
    log_info(logger, f"[INFO] Found {len(dead_connections)} potential dead connections")

    for row in dead_connections:

        src_ip, dst_ip, _, dst_port, protocol = row[:5]

        alert_id = f"{src_ip}_{dst_ip}_{protocol}_{dst_port}_DeadConnection"

        message = (
            f"Dead Connection Detected:\n"
            f"Source: {src_ip}\n"
            f"Destination: {dst_ip}:{dst_port}\n"
            f"Protocol: {protocol}\n"
        )

        log_info(
            logger,
            f"[INFO] Dead connection detected: {src_ip}->{dst_ip}:{dst_port} {protocol}",
        )

        # Add a Tag to the matching row using update_tag
        if not update_tag_to_allflows(
            "allflows",
            "DeadConnectionDetection;",
            src_ip,
            dst_ip,
            dst_port,
            protocol,
            LOCAL_NETWORKS,
        ):
            log_error(
                logger,
                f"[ERROR] Failed to add tag for flow: {src_ip} -> {dst_ip}:{dst_port}",
            )

        handle_alert(
            config_dict,
            "DeadConnectionDetection",
            message,
            src_ip,
            row,
            "Dead Connection Detected",
            dst_ip,
            dst_port,
            alert_id,
        )

    log_info(logger, "[INFO] Finished detecting unresponsive destinations")
