import logging
import sqlite3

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


def run_detectors(rows, config_dict, synthetic=False, *, enrichment=None):
    """One stage runner for real and isolated synthetic execution."""

    def enabled(key):
        return int(config_dict.get(key, 0)) > 0

    if not synthetic:
        if enabled("OfflineHostDetection"):
            detect_offline_hosts(config_dict)
        if enabled("BandwidthAnomalyDetection"):
            detect_bandwidth_anomaly(config_dict)

    enrichment = {} if enrichment is None else enrichment
    for key, loader in (
        ("GeolocationFlowsDetection", load_geolocation_data),
        ("ReputationListDetection", load_reputation_data),
    ):
        if enabled(key) and key not in enrichment:
            enrichment[key] = loader()
    geolocation_data = enrichment.get("GeolocationFlowsDetection")
    reputation_data = enrichment.get("ReputationListDetection")
    if synthetic and (geolocation_data is False or reputation_data is False):
        raise RuntimeError("Detection enrichment loading failed")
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
        ("DeadConnectionDetection", detect_dead_connections),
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
        if not enabled(key):
            continue
        if key == "DeadConnectionDetection":
            if not synthetic:
                detector(config_dict)
            continue
        elif key == "GeolocationFlowsDetection":
            result = detector(filtered_rows, config_dict, geolocation_data)
        elif key == "ReputationListDetection":
            result = detector(filtered_rows, config_dict, reputation_data)
        elif key == "RogueDhcpDetection":
            result = detector(dhcp_rows, config_dict)
        else:
            result = detector(filtered_rows, config_dict)
        if synthetic and result is False:
            raise RuntimeError(f"{key} failed")


def process_data():
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Processing started.")
    config_dict = get_config_settings()
    if not config_dict:
        log_error(logger, "[ERROR] Failed to load configuration settings")
        return
    if int(config_dict.get("ScheduleProcessor", 0)) != 1:
        return
    newflows = get_new_flows(clear=int(config_dict.get("CleanNewFlows", 0)) == 1)
    real_rows = [row for row in newflows if not isinstance(row, SyntheticFlowRow)]
    synthetic_rows = [row for row in newflows if isinstance(row, SyntheticFlowRow)]
    try:
        if real_rows:
            update_all_flows(real_rows, config_dict)
            update_traffic_stats(real_rows, config_dict)
            run_detectors(real_rows, config_dict)
        elif synthetic_rows:
            # Historical detectors still execute against real state, never synthetic history.
            for key, detector in (
                ("OfflineHostDetection", detect_offline_hosts),
                ("BandwidthAnomalyDetection", detect_bandwidth_anomaly),
                ("DeadConnectionDetection", detect_dead_connections),
            ):
                if int(config_dict.get(key, 0)) > 0:
                    detector(config_dict)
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
    enrichment = {}
    for row in synthetic_rows:
        try:
            with synthetic_execution():
                run_detectors([row], config_dict, synthetic=True, enrichment=enrichment)
            complete_probe(row.probe_id)
            delete_synthetic_flow(row.probe_id)
        except Exception as exc:
            # Leave the transient row for retry; a swallowed detector error also fails the context.
            log_warn(
                logger, f"[WARN] Synthetic detection failed for {row.probe_id}: {exc}"
            )
    log_info(logger, "[INFO] Processing finished.")
