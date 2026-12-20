import logging
from ipaddress import ip_network

import requests

from src.database.reputation import (
    get_all_reputation_records,
    replace_reputation_records,
)
from src.utils.locallogging import log_error, log_info


def import_reputation_list(config_dict):
    """
    Merge and validate all configured reputation feeds, then replace the snapshot.

    Args:
        config_dict (dict): Configuration dictionary.
    """

    logger = logging.getLogger(__name__)
    try:
        reputation_urls = dict.fromkeys(
            url.strip()
            for url in config_dict.get(
                "ReputationUrl",
                "https://iplists.firehol.org/files/firehol_level1.netset",
            ).split(",")
            if url.strip()
        )
        if not reputation_urls:
            raise ValueError("No reputation list URLs configured")
        excluded_networks = [
            ip_network(net.strip())
            for net in config_dict.get("ReputationListRemove", "").split(",")
            if net.strip()
        ]
        processed_networks = set()
        for reputation_url in reputation_urls:
            log_info(
                logger,
                f"[INFO] Downloading IP bad reputation list from {reputation_url}",
            )
            response = requests.get(reputation_url, timeout=60)
            response.raise_for_status()
            valid_count = 0
            for line in response.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                try:
                    network = ip_network(line)
                except ValueError as e:
                    raise ValueError(
                        f"Invalid network in reputation feed {reputation_url}: {line}"
                    ) from e
                valid_count += 1

                if any(
                    network.version == excluded.version and network.overlaps(excluded)
                    for excluded in excluded_networks
                ):
                    log_info(logger, f"[INFO] Excluding network: {line}")
                    continue

                start_ip = int(network.network_address)
                end_ip = int(network.broadcast_address)
                netmask = network.prefixlen
                processed_networks.add((str(network), start_ip, end_ip, netmask))

            if not valid_count:
                raise ValueError(
                    f"Reputation feed contains no networks: {reputation_url}"
                )
        if not replace_reputation_records(processed_networks):
            return False

        log_info(
            logger,
            f"[INFO] Imported {len(processed_networks)} networks into the reputation table.",
        )
        return True
    except requests.exceptions.RequestException as e:
        log_error(
            logger, f"[ERROR] Failed to download reputation list {reputation_url}: {e}"
        )
    except ValueError as e:
        log_error(logger, f"[ERROR] Invalid reputation snapshot: {e}")
    return False


def load_reputation_data():
    """
    Load reputation list data from the database into memory.

    Returns:
        list: A list of tuples containing (network, country_name).
    """

    geolocation_data = get_all_reputation_records()

    return geolocation_data
