import logging

from src.database.alerts import summarize_alerts_by_ip_last_seen
from src.database.localhosts import get_localhosts, update_localhost_threat_score
from src.database.trafficstats import get_all_ips_traffic_status
from src.utils.locallogging import log_error, log_info, log_warn


def calculate_update_threat_scores():
    """
    Calculate threat scores for all hosts in the localhosts database based on their alert counts.
    Updates the threat_score field in the database for each localhost.

    Threat score is on a scale of 0-100, where:
    - 0: No alerts (safe)
    - 1-25: Low threat (few alerts)
    - 26-50: Medium threat
    - 51-75: High threat
    - 76-100: Critical threat (many alerts)

    Returns:
        dict: A dictionary with IP addresses as keys and calculated threat scores as values
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting threat score calculation for all hosts")

    # Get all localhosts
    localhosts = get_localhosts()
    if localhosts is None:
        raise RuntimeError("Unable to retrieve local hosts for threat scoring")
    if not localhosts:
        log_warn(logger, "[WARN] No localhosts found in database for threat scoring")
        return {}

    # Get alert summaries for each IP using existing summarize_alerts_by_ip function
    alerts_summary = summarize_alerts_by_ip_last_seen()
    if alerts_summary is None or "error" in alerts_summary:
        error = (
            alerts_summary.get("error", "Alert summary unavailable")
            if isinstance(alerts_summary, dict)
            else "Alert summary unavailable"
        )
        raise RuntimeError(f"Unable to retrieve alert summaries: {error}")

    # Process the alert summary to get total counts per IP
    alert_counts = {}
    for ip_address, data in alerts_summary.items():
        if "alert_intervals" in data:
            # Sum up all hourly alert counts
            total_alerts = sum(data["alert_intervals"])
            alert_counts[ip_address] = total_alerts

    # Calculate and update threat scores
    results = {}

    # Get traffic status for all IPs
    traffic_status = get_all_ips_traffic_status()  # Returns {ip: True/False}
    if traffic_status is None:
        raise RuntimeError("Unable to retrieve traffic status for threat scoring")

    for ip_address in localhosts:
        if not ip_address:
            continue
        if not traffic_status.get(ip_address, False):
            threat_score = -1
            log_info(
                logger,
                f"[INFO] No traffic for {ip_address}, setting threat score to -1",
            )
        else:
            alert_count = alert_counts.get(ip_address, 0)
            if alert_count == 0:
                threat_score = 0
            elif alert_count < 5:
                threat_score = min(10 * alert_count, 100)
            elif alert_count < 20:
                threat_score = min(40 + (alert_count - 5) * 2, 100)
            else:
                threat_score = min(70 + (alert_count - 20) * 0.5, 100)
            threat_score = round(threat_score)
            log_info(
                logger,
                f"[DEBUG] Calculated threat score for {ip_address}: {threat_score} (based on {alert_count} alerts)",
            )

        if update_localhost_threat_score(ip_address, threat_score) is not True:
            log_error(logger, f"[ERROR] Failed to update threat score for {ip_address}")
            raise RuntimeError(f"Failed to persist threat score for {ip_address}")
        results[ip_address] = threat_score

    log_info(logger, f"[INFO] Completed threat score updates for {len(results)} hosts")
    return results
