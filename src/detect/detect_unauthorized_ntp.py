import json
import logging

from src.database.configuration import get_local_network_cidrs
from src.notifications.core import handle_alert
from src.utils.locallogging import log_info, log_warn
from src.utils.network import is_ip_in_range


def detect_unauthorized_ntp(rows, config_dict):
    """
    Detect DNS traffic (port 53) that doesn't involve approved DNS servers,
    but only alert if the src_ip is in local networks.

    Args:
        rows: List of flow records
        config_dict: Dictionary containing configuration settings
    """

    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Detecting unauthorized NTP destinations")
    # Get the list of approved NTP servers
    approved_ntp_servers = set(
        config_dict.get("ApprovedLocalNtpServersList", "").split(",")
    )

    try:
        scopes_raw = config_dict.get("LocalNetworks", "[]")
        scopes = json.loads(scopes_raw)
        for scope in scopes:
            ntp_list = scope.get("ntp_servers", [])
            approved_ntp_servers.update(ntp_list)
    except Exception as e:
        log_warn(logger, f"[WARN] Could not parse scope NTP servers: {e}")

    if not approved_ntp_servers:
        log_warn(logger, "[WARN] No approved NTP servers configured")
        return

    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)

    filtered_rows = [row for row in rows if row[3] == 123]

    for row in filtered_rows:
        src_ip, dst_ip, src_port, dst_port, protocol = row[0:5]

        # Check if either IP is not in the approved NTP servers list
        if dst_ip not in approved_ntp_servers:
            # Equal-port NTP records (123 -> 123) carry no port ordering to
            # tell a request from a reply. A record from an approved server to
            # a local client is the server's reply, not a client request.
            if (
                src_port == dst_port
                and src_ip in approved_ntp_servers
                and is_ip_in_range(dst_ip, LOCAL_NETWORKS)
            ):
                continue
            if is_ip_in_range(src_ip, LOCAL_NETWORKS):
                # Create a unique identifier for this alert
                alert_id = f"{src_ip}_{dst_ip}__UnauthorizedNTP"

                log_info(
                    logger,
                    f"[INFO] Unauthorized NTP Traffic Detected: {src_ip} -> {dst_ip}",
                )

                message = (
                    f"Unauthorized NTP Traffic Detected:\n"
                    f"Source: {src_ip}:{src_port}\n"
                    f"Destination: {dst_ip}:{dst_port}\n"
                    f"Protocol: {protocol}"
                )

                handle_alert(
                    config_dict,
                    "BypassLocalNtpDetection",
                    message,
                    src_ip,
                    row,
                    "Unauthorized NTP Traffic Detected",
                    dst_ip,
                    dst_port,
                    alert_id,
                )

    log_info(logger, "[INFO] Finished detecting unauthorized NTP destinations")
