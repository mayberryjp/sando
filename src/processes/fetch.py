import logging
import os
import threading
import time

from src.const import CONST_REINITIALIZE_DB, IS_CONTAINER
from src.database.configuration import get_config_settings
from src.database.core import delete_aged_dbperformance
from src.database.explore import bulk_populate_master_flow_view, create_dns_key_value
from src.database.trafficstats import delete_old_traffic_stats
from src.integrations.adguarddns import get_adguard_dns_logs
from src.integrations.dns import resolve_empty_dns_responses
from src.integrations.geolocation import create_geolocation_db
from src.integrations.ipasn import create_asn_database
from src.integrations.mirendns import get_miren_dns_logs
from src.integrations.piholedns import get_pihole_ftl_logs
from src.integrations.reputation import import_reputation_list
from src.integrations.services import create_services_db
from src.integrations.tor import update_tor_nodes
from src.utils.client import (
    check_and_insert_new_release_action,
    upload_all_client_definitions,
    upload_configuration,
    upload_database_metrics,
)
from src.utils.locallogging import log_error, log_info, log_warn

if IS_CONTAINER:
    REINITIALIZE_DB = os.getenv("REINITIALIZE_DB", CONST_REINITIALIZE_DB)


def dns_logs_thread():
    """
    Fetch DNS logs from enabled integrations at the shared DNS fetch interval.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting hourly DNS logs fetch thread")
    dns_fetch_interval = 3600

    while True:
        try:
            config_dict = get_config_settings()

            if not config_dict:
                log_error(
                    logger,
                    "[ERROR] Failed to load configuration settings in DNS fetch thread",
                )
                time.sleep(60)  # Wait a minute before retrying
                continue

            dns_fetch_interval = config_dict.get("PiholeFetchInterval", 3600)

            if config_dict.get("StorePiHoleDnsQueryHistory", 0) > 0:
                log_info(logger, "[INFO] Fetching Pihole DNS query history (hourly)...")
                fetch_size = config_dict.get("PiHoleDnsFetchRecordSize", 10000)
                get_pihole_ftl_logs(fetch_size, config_dict)
                log_info(logger, "[INFO] Pihole DNS query history fetch completed")

            if config_dict.get("StoreAdGuardDnsQueryHistory", 0) > 0:
                log_info(
                    logger, "[INFO] Fetching Adguard DNS query history (hourly)..."
                )
                fetch_size = config_dict.get("PiHoleDnsFetchRecordSize", 10000)
                get_adguard_dns_logs(fetch_size, config_dict)
                log_info(logger, "[INFO] AdGuard DNS query history fetch completed")

            if config_dict.get("StoreMirenDnsQueryHistory", 0) > 0:
                log_info(logger, "[INFO] Fetching Miren DNS query history (hourly)...")
                get_miren_dns_logs(dns_fetch_interval, config_dict)
                log_info(logger, "[INFO] Miren DNS query history fetch completed")

            if config_dict.get(
                "PerformDnsResponseLookupsForInvestigations", 0
            ) > 0 and config_dict.get("DnsResponseLookupResolver", None):
                log_info(
                    logger, "[INFO] Preparing to resolve unresolved dns entries..."
                )
                resolve_empty_dns_responses(config_dict)
                log_info(logger, "[INFO] DNS query history fetch completed")

        except Exception as e:
            log_error(logger, f"[ERROR] Error during hourly DNS data fetch: {e}")

        # Wait for the next interval
        log_info(
            logger,
            f"[INFO] DNS logs thread sleeping for {dns_fetch_interval} seconds",
        )
        time.sleep(dns_fetch_interval)


def main():
    """
    Main program to fetch and update external data at a fixed interval.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting external data fetcher")
    config_dict = get_config_settings()
    if not config_dict:
        log_error(logger, "[ERROR] Failed to load configuration settings")
        exit(1)

    fetch_interval = config_dict.get("IntegrationFetchInterval", 86400)

    # Start the Pihole logs fetch thread
    pihole_thread = threading.Thread(target=dns_logs_thread, daemon=True)
    pihole_thread.start()
    log_info(logger, "[INFO] Started hourly DNS logs fetch thread")

    while True:
        config_dict = get_config_settings()
        if not config_dict:
            log_error(logger, "[ERROR] Failed to load configuration settings")
            exit(1)

        try:
            log_info(logger, "[INFO] Deleting old traffic stats...")
            delete_old_traffic_stats()
            log_info(logger, "[INFO] Finished deleting old traffic stats.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during deleting old traffic stats: {e}")

        try:
            log_info(logger, "[INFO] Purging aged performance records...")
            delete_aged_dbperformance(days=45)
            log_info(logger, "[INFO] Finished purging aged performance records.")
        except Exception as e:
            log_error(
                logger, f"[ERROR] Error during purging aged performance records: {e}"
            )

        try:
            if config_dict.get("SendDeviceClassificationsToHomelabApi", 0) > 0:
                log_info(
                    logger, "[INFO] Sending device classifications to Sando API..."
                )
                upload_all_client_definitions()
                log_info(logger, "[INFO] Device classification upload finished.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        try:
            if config_dict.get("SendConfigurationToCloudApi", 0) > 0:
                log_info(
                    logger, "[INFO] Sending instance configuration to Sando API..."
                )
                upload_configuration()
                log_info(logger, "[INFO] Instance configuration upload finished.")
                log_info(logger, "[INFO] Sending database metrics to Sando API...")
                upload_database_metrics()
                log_info(logger, "[INFO] Database metrics upload finished.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        try:
            if config_dict.get("ImportAsnDatabase", 0) > 0:
                log_info(logger, "[INFO] Retrieving IP2ASN Database...")
                if create_asn_database():
                    log_info(logger, "[INFO] IP2ASN update finished.")
                else:
                    log_warn(logger, "[WARN] IP2ASN update failed.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        try:
            if config_dict.get("TorFlowDetection", 0) > 0:
                log_info(logger, "[INFO] Fetching and updating Tor node list...")
                if update_tor_nodes(config_dict):
                    log_info(logger, "[INFO] Tor node list update finished.")
                else:
                    log_warn(logger, "[WARN] Tor node list update failed.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        try:
            if config_dict.get("ReputationListDetection", 0) > 0:
                log_info(logger, "[INFO] Fetching and updating reputation list...")
                if import_reputation_list(config_dict):
                    log_info(logger, "[INFO] Reputation list update finished.")
                else:
                    log_warn(logger, "[WARN] Reputation list update failed.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        try:
            if config_dict.get("ImportServicesList", 0) > 0:
                log_info(logger, "[INFO] Fetching and updating services list...")
                if create_services_db():
                    log_info(logger, "[INFO] Services list download finished.")
                else:
                    log_warn(logger, "[WARN] Services list update failed.")
        except Exception as e:
            log_error(logger, f"[ERROR] Error during data fetch: {e}")

        log_info(logger, "[INFO] Fetching and updating geolocation data..")
        geolocation_result = create_geolocation_db()
        if geolocation_result is True:
            log_info(logger, "[INFO] Geolocation update finished.")
        elif geolocation_result is False:
            log_warn(logger, "[WARN] Geolocation update failed.")

        log_info(logger, "[INFO] Creating DNS Key Value Pairs..")
        create_dns_key_value()
        log_info(logger, "[INFO] DNS Key Value Pairs creation finished.")

        log_info(logger, "[INFO] Populating Explore Master Flow Table..")
        if bulk_populate_master_flow_view():
            log_info(logger, "[INFO] Populating Explore Master Flow Table finished.")
        else:
            log_warn(logger, "[WARN] Populating Explore Master Flow Table failed.")

        log_info(logger, "[INFO] Checking for new releases..")
        check_and_insert_new_release_action()
        log_info(logger, "[INFO] New release check finished.")

        # Wait for the next interval
        log_info(
            logger,
            f"[INFO] Sleeping for {fetch_interval} seconds before the next fetch.",
        )
        time.sleep(fetch_interval)


if __name__ == "__main__":
    logger = logging.getLogger(__name__)
    STARTUP_DELAY = 30
    log_info(
        logger,
        f"[INFO] Starting fetcher, waiting {STARTUP_DELAY} seconds before starting processing",
    )
    time.sleep(STARTUP_DELAY)
    main()
