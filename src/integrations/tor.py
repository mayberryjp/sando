import logging
from ipaddress import ip_address

import requests

from src.database.tornodes import replace_tor_nodes
from src.utils.locallogging import log_error, log_info


def update_tor_nodes(config_dict):
    """
    Download and update Tor node list from dan.me.uk.
    Replace the stored snapshot only after downloading and validating every IP.
    """
    logger = logging.getLogger(__name__)
    log_info(logger, "[INFO] Starting tor node processing")

    tor_nodes_url = config_dict.get(
        "TorNodesUrl", "https://www.dan.me.uk/torlist/?full"
    )

    try:
        log_info(logger, "[INFO] About to request tor node list from dan.me.uk")
        # Download new list with timeout
        response = requests.get(
            tor_nodes_url,
            headers={
                "User-Agent": "SANDO TorNode Checker (https://www.reddit.com/r/SandoSecurityAndDhcp/"
            },
            timeout=30,  # 30 second timeout
        )
        if response.status_code != 200:
            log_error(
                logger,
                f"[ERROR] Failed to download Tor node list: {response.status_code}",
            )
            return False
        log_info(logger, "[INFO] Successfully downloaded Tor node list")
        # Parse IPs (one per line)
        tor_nodes = {
            str(ip_address(line.strip()))
            for line in response.text.splitlines()
            if line.strip()
        }
        if not tor_nodes:
            raise ValueError("Tor feed contains no IP addresses")
        if not replace_tor_nodes(tor_nodes):
            return False

        log_info(logger, f"[INFO] Updated Tor node list with {len(tor_nodes)} nodes")

    except (requests.RequestException, ValueError) as e:
        log_error(logger, f"[ERROR] Error updating Tor nodes: {e}")
        return False

    log_info(logger, "[INFO] Finished tor node processing")
    return True
