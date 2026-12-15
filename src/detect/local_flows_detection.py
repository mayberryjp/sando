import logging

from src.database.configuration import get_local_network_cidrs, get_routers
from src.notifications.core import handle_alert
from src.utils.locallogging import log_info
from src.utils.network import is_ip_in_range


def local_flows_detection(rows, config_dict):
    """
    Detect and handle flows where both src_ip and dst_ip are in LOCAL_NETWORKS,
    excluding any flows involving ROUTER_IPADDRESS.
    TCP/UDP alerts use the higher-port endpoint as the presumed client and
    group repeated connections by client, server, protocol, and server port.
    """
    logger = logging.getLogger(__name__)
    ROUTER_LIST = get_routers(config_dict)
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)

    log_info(
        logger,
        "[INFO] Detecting flows for the same local networks going through the router",
    )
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

        # Skip if either IP is in ROUTER_IPADDRESS array
        is_router_ip = False
        for router_ip in ROUTER_LIST:
            if src_ip == router_ip or dst_ip == router_ip:
                is_router_ip = True

        if is_router_ip:
            continue

        # Determine if both IPs are in LOCAL_NETWORKS
        is_src_local = False
        is_dst_local = False
        if is_ip_in_range(src_ip, LOCAL_NETWORKS):
            is_src_local = True
        if is_ip_in_range(dst_ip, LOCAL_NETWORKS):
            is_dst_local = True

        if is_src_local and is_dst_local:
            alert_flow = row
            if protocol in (6, 17):
                if src_port < dst_port:
                    src_ip, dst_ip = dst_ip, src_ip
                    src_port, dst_port = dst_port, src_port
                    # Preserve exporter direction for storage and later detectors.
                    alert_flow = [src_ip, dst_ip, src_port, dst_port, *row[4:]]
                alert_id = (
                    f"{src_ip}_{dst_ip}_{protocol}_{dst_port}_LocalFlowsDetection"
                )
            else:
                alert_id = (
                    f"{src_ip}_{dst_ip}_{protocol}_{src_port}_{dst_port}_LocalFlowsDetection"
                )

            log_info(
                logger, f"[INFO] Flow involves two local hosts: {src_ip} and {dst_ip}"
            )
            message = f"Flow involves two local hosts: {src_ip} and {dst_ip}"

            handle_alert(
                config_dict,
                "LocalFlowsDetection",
                message,
                src_ip,
                alert_flow,
                "Flow involves two local hosts",
                dst_ip,
                dst_port,
                alert_id,
            )

    log_info(
        logger,
        "[INFO] Finished detecting flows for the same local network going through the router",
    )
