import logging

from src.database.configuration import get_local_network_cidrs
from src.notifications.core import handle_alert
from src.utils.locallogging import log_info
from src.utils.network import is_ip_in_range, normalize_flow_direction


def foreign_flows_detection(rows, config_dict):
    """
    Detect and handle flows where neither src_ip nor dst_ip is in LOCAL_NETWORKS.
    TCP/UDP alerts use the higher-port endpoint as the presumed client and
    group repeated connections by client, server, protocol, and server port.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Detecting flows that don't involve any local network")
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)

    for row in rows:
        (
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            packets,
            bytes_,
            flow_start,
            flow_end,
            *_,
        ) = row

        # Determine if neither src_ip nor dst_ip is in LOCAL_NETWORKS
        is_src_local = False
        is_dst_local = False

        if is_ip_in_range(src_ip, LOCAL_NETWORKS):
            is_src_local = True
        if is_ip_in_range(dst_ip, LOCAL_NETWORKS):
            is_dst_local = True

        if not is_src_local and not is_dst_local:
            alert_flow = normalize_flow_direction(row)
            src_ip, dst_ip, src_port, dst_port = alert_flow[:4]
            if protocol in (6, 17):
                alert_id = (
                    f"{src_ip}_{dst_ip}_{protocol}_{dst_port}_ForeignFlowsDetection"
                )
            else:
                alert_id = f"{src_ip}_{dst_ip}_{protocol}_{src_port}_{dst_port}_ForeignFlowsDetection"

            log_info(
                logger, f"[INFO] Flow involves two foreign hosts: {src_ip} and {dst_ip}"
            )

            message = f"Flow involves two foreign hosts: {src_ip} and {dst_ip}"

            handle_alert(
                config_dict,
                "ForeignFlowsDetection",
                message,
                src_ip,
                alert_flow,
                "Flow involves two foreign hosts",
                dst_ip,
                dst_port,
                alert_id,
            )

    log_info(
        logger, "[INFO] Finished detecting flows that don't involve any local network"
    )
