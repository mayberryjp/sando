import logging
import sqlite3
from ipaddress import ip_network

import requests

from src.database.reputation import get_all_reputation_records, replace_reputation
from src.utils.locallogging import log_error, log_info

DEFAULT_REPUTATION_URL = "https://iplists.firehol.org/files/firehol_level1.netset"


def import_reputation_list(config_dict):
    """
    Downloads the reputation lists and imports them into the reputationlist table
    in the geolocations.db database.

    ReputationUrl may hold several list URLs separated by commas. Every list is
    downloaded first, then the table is replaced in one transaction, so entries
    that dropped off a list (for example an address that stopped attacking) do
    not stay behind and a failed download keeps the previous data.

    Args:
        config_dict (dict): Configuration dictionary.
    """

    logger = logging.getLogger(__name__)
    reputation_urls = [
        url.strip()
        for url in str(config_dict.get("ReputationUrl", DEFAULT_REPUTATION_URL)).split(
            ","
        )
        if url.strip()
    ]

    # Default to an empty list if no excluded networks are provided
    excluded_networks = [
        ip_network(net.strip())
        for net in str(config_dict.get("ReputationListRemove", "")).split(",")
        if net.strip()
    ]

    try:
        # Download the reputation lists
        netset_data = []
        for reputation_url in reputation_urls:
            log_info(
                logger,
                f"[INFO] Downloading IP bad reputation list from {reputation_url}",
            )
            response = requests.get(reputation_url, timeout=10)
            response.raise_for_status()
            netset_data.extend(response.text.splitlines())

        # Filter and process the netset data
        processed_networks = {}
        for line in netset_data:
            line = line.strip()
            if not line or line.startswith("#"):  # Ignore comments and empty lines
                continue

            try:
                network = ip_network(line)

                # Exclude networks in the excluded list
                if any(
                    network.version == excluded.version and network.overlaps(excluded)
                    for excluded in excluded_networks
                ):
                    log_info(logger, f"[INFO] Excluding network: {line}")
                    continue

                # Calculate start_ip, end_ip, and netmask
                start_ip = int(network.network_address)
                end_ip = int(network.broadcast_address)
                netmask = network.prefixlen
                processed_networks[str(network)] = (
                    str(network),
                    start_ip,
                    end_ip,
                    netmask,
                )
            except ValueError:
                log_error(
                    logger, f"[ERROR] Invalid network entry in reputation list: {line}"
                )

        if not processed_networks:
            log_error(
                logger, "[ERROR] Reputation lists held no networks, keeping old data."
            )
            return

        if not replace_reputation(list(processed_networks.values())):
            return

        log_info(
            logger,
            f"[INFO] Imported {len(processed_networks)} networks into the reputation table.",
        )
    except requests.exceptions.RequestException as e:
        log_error(logger, f"[ERROR] Failed to download reputation list: {e}")
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Database error: {e}")
    except Exception as e:
        log_error(logger, f"[ERROR] Unexpected error: {e}")


def load_reputation_data():
    """
    Load reputation list data from the database into memory.

    Returns:
        list: A list of tuples containing (network, country_name).
    """

    geolocation_data = get_all_reputation_records()

    return geolocation_data
