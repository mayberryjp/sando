import logging

from src.database.configuration import get_local_network_cidrs, get_management_networks
from src.notifications.core import handle_alert
from src.utils.locallogging import log_info
from src.utils.network import is_ip_in_range


def detect_new_inbound_connections(rows, config_dict):
    """
    Detect non-local clients connecting to local servers.

    Destination ports lower than or equal to source ports are eligible,
    matching the outbound detector's heuristic rather than TCP handshake state.
    Sources in ManagementNetworks are excluded from this detection only.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Preparing to detect new inbound connections")
    local_networks = get_local_network_cidrs(config_dict)
    management_networks = get_management_networks(config_dict)

    for row in rows:
        src_ip, dst_ip, src_port, dst_port, protocol = row[0:5]
        if (
            is_ip_in_range(src_ip, local_networks)
            or is_ip_in_range(src_ip, management_networks)
            or not is_ip_in_range(dst_ip, local_networks)
            or dst_port > src_port
        ):
            continue

        alert_id = f"{src_ip}_{dst_ip}_{protocol}_{dst_port}_NewInboundDetection"
        message = (
            "New inbound connection detected:\n"
            f"Remote client: {src_ip}\n"
            f"Local server: {dst_ip}:{dst_port}\n"
            f"Protocol: {protocol}"
        )
        log_info(
            logger,
            f"[INFO] New inbound connection detected: {src_ip} -> {dst_ip}:{dst_port}",
        )
        handle_alert(
            config_dict,
            "NewInboundDetection",
            message,
            dst_ip,
            row,
            "New inbound connection detected",
            src_ip,
            dst_port,
            alert_id,
        )

    log_info(logger, "[INFO] Finished detecting new inbound connections")
