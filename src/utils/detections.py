import logging
import sqlite3
import time

from src.const import (
    CONST_SYNTHETICS_PROCESS_BATCH_SIZE,
    CONST_SYNTHETICS_PROCESS_BUDGET_SECONDS,
)
from src.database.allflows import update_all_flows
from src.database.configuration import get_config_settings
from src.database.newflows import SyntheticFlowRow, delete_synthetic_flow, get_new_flows
from src.database.synthetics import complete_probe
from src.database.trafficstats import update_traffic_stats
from src.detect.detect_bandwidth_anomaly import detect_bandwidth_anomaly
from src.detect.detect_custom_tag import detect_custom_tag
from src.detect.detect_dead_connections import detect_dead_connections
from src.detect.detect_geolocation_flows import detect_geolocation_flows
from src.detect.detect_high_bandwidth_flows import detect_high_bandwidth_flows
from src.detect.detect_high_risk_ports import detect_high_risk_ports
from src.detect.detect_incorrect_authoritative_dns import (
    detect_incorrect_authoritative_dns,
)
from src.detect.detect_incorrect_ntp_stratum import detect_incorrect_ntp_stratum
from src.detect.detect_many_destinations import detect_many_destinations
from src.detect.detect_new_inbound_connections import detect_new_inbound_connections
from src.detect.detect_new_outbound_connections import detect_new_outbound_connections
from src.detect.detect_offline_hosts import detect_offline_hosts
from src.detect.detect_port_scanning import detect_port_scanning
from src.detect.detect_reputation_flows import detect_reputation_flows
from src.detect.detect_rogue_dhcp import detect_rogue_dhcp
from src.detect.detect_tor_traffic import detect_tor_traffic
from src.detect.detect_unauthorized_dns import detect_unauthorized_dns
from src.detect.detect_unauthorized_ntp import detect_unauthorized_ntp
from src.detect.detect_vpn_traffic import detect_vpn_traffic
from src.detect.foreign_flows_detection import foreign_flows_detection
from src.detect.local_flows_detection import local_flows_detection
from src.detect.router_flow_detections import router_flows_detection
from src.detect.update_localhosts import update_local_hosts
from src.integrations.geolocation import load_geolocation_data
from src.integrations.reputation import load_reputation_data
from src.utils.locallogging import log_error, log_info, log_warn
from src.utils.synthetic_context import synthetic_execution

_last_synthetic_probe_id = ""


def run_historical_detectors(config_dict):
    """Run state-based historical detectors once without synthetic-flow history."""
    for key, detector in (
        ("OfflineHostDetection", detect_offline_hosts),
        ("BandwidthAnomalyDetection", detect_bandwidth_anomaly),
        ("DeadConnectionDetection", detect_dead_connections),
    ):
        if int(config_dict.get(key, 0)) > 0:
            detector(config_dict)


def _load_detection_enrichment(config_dict, enrichment):
    """Cache both usable snapshots and failures for one processor cycle."""
    unavailable = []
    for key, loader in (
        ("GeolocationFlowsDetection", load_geolocation_data),
        ("ReputationListDetection", load_reputation_data),
    ):
        if int(config_dict.get(key, 0)) <= 0:
            continue
        if key not in enrichment:
            try:
                data = loader()
                if data is None or data is False:
                    raise RuntimeError("Reference snapshot could not be loaded")
                enrichment[key] = data
            except (
                sqlite3.Error,
                ValueError,
                TypeError,
                OSError,
                RuntimeError,
                ArithmeticError,
            ) as exc:
                enrichment[key] = None
                log_warn(
                    logging.getLogger(__name__),
                    f"[WARN] {key} unavailable; detection coverage incomplete: {exc}",
                )
        if enrichment[key] is None or enrichment[key] is False:
            unavailable.append(key)
    return unavailable


def run_detectors(rows, config_dict, synthetic=False, *, enrichment=None):
    """Run available stages; incomplete coverage never passes a synthetic probe."""

    def enabled(key):
        return int(config_dict.get(key, 0)) > 0

    if not synthetic:
        run_historical_detectors(config_dict)

    enrichment = {} if enrichment is None else enrichment
    unavailable = _load_detection_enrichment(config_dict, enrichment)
    geolocation_data = enrichment.get("GeolocationFlowsDetection")
    reputation_data = enrichment.get("ReputationListDetection")
    if enabled("NewHostsDetection"):
        result = update_local_hosts(rows, config_dict)
        if synthetic and result is False:
            raise RuntimeError("NewHostsDetection failed")

    filtered_rows = [row for row in rows if "IgnoreList" not in str(row[11])]
    for key, tag in (
        ("RemoveMulticastFlows", "Multicast"),
        ("RemoveLinkLocalFlows", "LinkLocal"),
    ):
        if enabled(key):
            filtered_rows = [row for row in filtered_rows if tag not in str(row[11])]

    # DHCP replies must survive broadcast suppression, but not the other exclusions.
    dhcp_rows = filtered_rows
    if enabled("RemoveBroadcastFlows"):
        filtered_rows = [
            row for row in filtered_rows if "Broadcast" not in str(row[11])
        ]

    stages = (
        ("NewOutboundDetection", detect_new_outbound_connections),
        ("NewInboundDetection", detect_new_inbound_connections),
        ("RouterFlowsDetection", router_flows_detection),
        ("ForeignFlowsDetection", foreign_flows_detection),
        ("LocalFlowsDetection", local_flows_detection),
        ("BypassLocalDnsDetection", detect_unauthorized_dns),
        ("BypassLocalNtpDetection", detect_unauthorized_ntp),
        ("IncorrectAuthoritativeDnsDetection", detect_incorrect_authoritative_dns),
        ("IncorrectNtpStratumDetection", detect_incorrect_ntp_stratum),
        ("GeolocationFlowsDetection", detect_geolocation_flows),
        ("ReputationListDetection", detect_reputation_flows),
        ("VpnTrafficDetection", detect_vpn_traffic),
        ("HighRiskPortDetection", detect_high_risk_ports),
        ("ManyDestinationsDetection", detect_many_destinations),
        ("PortScanDetection", detect_port_scanning),
        ("TorFlowDetection", detect_tor_traffic),
        ("HighBandwidthFlowDetection", detect_high_bandwidth_flows),
        ("RogueDhcpDetection", detect_rogue_dhcp),
        ("AlertOnCustomTags", detect_custom_tag),
    )
    for key, detector in stages:
        if not enabled(key) or key in unavailable:
            continue
        if key == "GeolocationFlowsDetection":
            result = detector(filtered_rows, config_dict, geolocation_data)
        elif key == "ReputationListDetection":
            result = detector(filtered_rows, config_dict, reputation_data)
        elif key == "RogueDhcpDetection":
            result = detector(dhcp_rows, config_dict)
        else:
            result = detector(filtered_rows, config_dict)
        if synthetic and result is False:
            raise RuntimeError(f"{key} failed")

    if unavailable:
        if synthetic:
            raise RuntimeError(
                "Detection coverage incomplete: " + ", ".join(unavailable)
            )
        return False


def process_data():
    global _last_synthetic_probe_id

    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Processing started.")
    config_dict = get_config_settings()
    if not config_dict:
        log_error(logger, "[ERROR] Failed to load configuration settings")
        return
    if int(config_dict.get("ScheduleProcessor", 0)) != 1:
        return
    newflows = get_new_flows(
        clear=int(config_dict.get("CleanNewFlows", 0)) == 1,
        synthetic_limit=CONST_SYNTHETICS_PROCESS_BATCH_SIZE,
        synthetic_after=_last_synthetic_probe_id,
    )
    real_rows = [row for row in newflows if not isinstance(row, SyntheticFlowRow)]
    synthetic_rows = [row for row in newflows if isinstance(row, SyntheticFlowRow)]
    enrichment = {}
    unavailable = []
    try:
        if newflows:
            unavailable = _load_detection_enrichment(config_dict, enrichment)
            if unavailable:
                log_error(
                    logger,
                    "[ERROR] Detection coverage incomplete; unavailable stages: "
                    + ", ".join(unavailable),
                )
        if real_rows:
            update_all_flows(real_rows, config_dict)
            update_traffic_stats(real_rows, config_dict)
            run_detectors(real_rows, config_dict, enrichment=enrichment)
        else:
            # Historical state is checked even when the pending batch is empty
            # or contains only synthetic probes.
            run_historical_detectors(config_dict)
    except (
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RuntimeError,
        ArithmeticError,
        AttributeError,
    ) as exc:
        log_error(
            logger,
            f"[ERROR] Real-flow processing failed; continuing synthetic probes: {exc}",
        )
    if unavailable:
        if synthetic_rows:
            log_warn(
                logger,
                "[WARN] Synthetic probes deferred until reference data recovers; "
                "probes remain pending for retry",
            )
    else:
        deadline = time.monotonic() + CONST_SYNTHETICS_PROCESS_BUDGET_SECONDS
        for row in synthetic_rows:
            if time.monotonic() >= deadline:
                log_warn(
                    logger,
                    "[WARN] Synthetic processing time budget reached; "
                    "remaining probes stay pending for a later cycle",
                )
                break
            _last_synthetic_probe_id = row.probe_id
            try:
                with synthetic_execution():
                    run_detectors(
                        [row], config_dict, synthetic=True, enrichment=enrichment
                    )
                complete_probe(row.probe_id)
                delete_synthetic_flow(row.probe_id)
            except Exception as exc:
                # Leave the row pending, but rotate past it on the next cycle.
                log_warn(
                    logger,
                    f"[WARN] Synthetic detection failed for {row.probe_id}: {exc}",
                )
    log_info(logger, "[INFO] Processing finished.")
