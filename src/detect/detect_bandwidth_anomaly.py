# Bandwidth anomaly detection for localhosts
import logging
from datetime import datetime, timedelta
from statistics import quantiles

from src.database.localhosts import get_localhosts_all
from src.database.trafficstats import (
    get_all_ips_traffic_status,
    get_traffic_stats_for_ip,
)
from src.notifications.core import handle_alert
from src.utils.locallogging import log_error, log_info


def detect_bandwidth_anomaly(config_dict):
    """
    Compare current-hour bytes against a multiplier of P99 for the previous
    100 completed hours. Require a full baseline and apply no volume floor.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting bandwidth anomaly detection for all localhosts.")

    # Get all localhosts with full details
    localhosts = get_localhosts_all()
    if not localhosts:
        log_info(logger, "[INFO] No localhosts found for bandwidth anomaly detection.")
        return

    # Get traffic status for all IPs (not strictly needed, but could be used to skip inactive hosts)
    ip_traffic_status = get_all_ips_traffic_status()
    if ip_traffic_status is None:
        log_error(
            logger,
            "[ERROR] Failed to load traffic status for bandwidth anomaly detection",
        )
        return

    for host in localhosts:
        ip = host.get("ip_address")
        if not ip:
            continue

        # Optionally skip hosts with no traffic in last 100 hours
        if not ip_traffic_status.get(ip, False):
            continue

        stats = get_traffic_stats_for_ip(ip, hours=101)
        current_time = datetime.now().replace(minute=0, second=0, microsecond=0)
        current_timestamp = current_time.strftime("%Y-%m-%d:%H")
        start_timestamp = (current_time - timedelta(hours=100)).strftime("%Y-%m-%d:%H")
        current_hour = next(
            (s for s in stats if s["timestamp"] == current_timestamp), None
        )
        if current_hour is None or current_hour["total_bytes"] is None:
            continue

        historical_bytes = [
            s["total_bytes"]
            for s in stats
            if start_timestamp <= s["timestamp"] < current_timestamp
            and s["total_bytes"] is not None
        ]
        if len(historical_bytes) != 100:
            continue

        p99_bytes = quantiles(historical_bytes, n=100, method="inclusive")[98]
        current_bytes = current_hour["total_bytes"]
        multiplier = float(config_dict.get("BandwidthAnomalyMuliplierThreshold", 10))
        threshold = p99_bytes * multiplier

        if current_bytes > threshold:
            alert_id = f"{ip}_BandwidthAnomaly_{current_hour['timestamp']}"
            message = (
                f"Bandwidth Anomaly Detected:\n"
                f"IP Address: {ip}\n"
                f"Current Hour Bytes: {current_bytes}\n"
                f"Threshold ({multiplier}x P99): {threshold:.2f}\n"
                f"P99 Previous 100 Completed Hours: {p99_bytes:.2f}\n"
                f"Timestamp: {current_hour['timestamp']}"
            )
            log_info(
                logger,
                f"[INFO] Bandwidth anomaly detected for {ip}: Current={current_bytes}, Threshold={threshold:.2f}, P99={p99_bytes:.2f}",
            )
            handle_alert(
                config_dict,
                "BandwidthAnomalyDetection",
                message,
                ip,
                current_hour,
                "Bandwidth Anomaly Detected",
                f"Current: {current_bytes}",
                f"Threshold: {threshold:.2f}",
                alert_id,
            )

    log_info(logger, "[INFO] Finished bandwidth anomaly detection for all localhosts.")
