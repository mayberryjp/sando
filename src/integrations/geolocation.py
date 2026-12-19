import csv
import ipaddress
import logging
import os
import zipfile

import requests  # Add this import

from src.const import CONST_GEOLOCATION_DB, CONST_SITE, IS_CONTAINER
from src.database.configuration import (
    get_config_settings,
    get_local_network_cidrs,
    get_other_networks,
)
from src.database.geolocation import (
    get_all_geolocations,
    get_country_by_ip_int,
    replace_geolocation_records,
)
from src.utils.locallogging import log_error, log_info, log_warn
from src.utils.network import ip_network_to_range, ip_to_int

if IS_CONTAINER:
    SITE = os.getenv("SITE", CONST_SITE)


def create_geolocation_db():
    """
    Fetches the MaxMind GeoLite2 database from their API, extracts the CSV files, and creates a SQLite database.
    Falls back to using local copies if the download fails.
    Also adds LOCAL_NETWORKS with SITE_NAME as country.
    """
    logger = logging.getLogger(__name__)

    config_dict = get_config_settings()
    LOCAL_NETWORKS = get_local_network_cidrs(config_dict)

    api_key = config_dict.get("MaxMindAPIKey", None)
    # Return and do nothing if api_key is an empty string
    if api_key == "":
        log_info(
            logger,
            "[INFO] No MaxMind API key provided, skipping geolocation DB creation.",
        )
        return

    # Remove trailing commas to avoid creating tuples
    blocks_csv_url = "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key={api_key}&suffix=zip"
    locations_csv_url = "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key={api_key}&suffix=zip"

    temp_dir = os.path.dirname(CONST_GEOLOCATION_DB)
    # Define paths for files
    blocks_zip_path = os.path.join(temp_dir, "GeoLite2-Country-Blocks.zip")
    locations_zip_path = os.path.join(temp_dir, "GeoLite2-Country-Locations.zip")
    blocks_csv_paths = [
        os.path.join(temp_dir, f"GeoLite2-Country-Blocks-IPv{version}.csv")
        for version in (4, 6)
    ]
    locations_csv_path = os.path.join(temp_dir, "GeoLite2-Country-Locations-en.csv")

    download_successful = True  # Flag to track if download was successful

    try:
        # Step 1: Create temporary directory if it doesn't exist
        os.makedirs(temp_dir, exist_ok=True)

        # Step 2: Try to download and extract the GeoLite2 database
        log_info(
            logger, "[INFO] Attempting to download GeoLite2 database from MaxMind..."
        )

        try:
            # Download blocks CSV
            blocks_response = requests.get(
                blocks_csv_url.format(api_key=api_key), stream=True, timeout=30
            )
            locations_response = requests.get(
                locations_csv_url.format(api_key=api_key), stream=True, timeout=30
            )

            if (
                blocks_response.status_code != 200
                or locations_response.status_code != 200
            ):
                download_successful = False
                log_warn(
                    logger,
                    "[WARN] Failed to download geolocation data. Will attempt to use local files.",
                )
            else:
                # Save downloaded files
                with open(blocks_zip_path, "wb") as f:
                    f.write(blocks_response.content)
                with open(locations_zip_path, "wb") as f:
                    f.write(locations_response.content)

                log_info(logger, "[INFO] Downloaded geolocation data successfully.")

        except (requests.RequestException, OSError) as e:
            download_successful = False
            log_warn(
                logger,
                f"[WARN] Error during download: {e}. Will attempt to use local files.",
            )

        # Extract files if download was successful
        if download_successful:
            log_info(logger, "[INFO] Extracting downloaded ZIP files...")

            # Function to extract ZIP files with flattened structure
            def extract_flat(zip_file_path, destination_dir):
                with zipfile.ZipFile(zip_file_path, "r") as zip_ref:
                    for file_info in zip_ref.infolist():
                        # Skip directories
                        if file_info.filename[-1] == "/":
                            continue

                        # Get just the base filename without path
                        base_filename = os.path.basename(file_info.filename)

                        # Skip if no filename (just a directory)
                        if not base_filename:
                            continue

                        # Extract the file data
                        file_data = zip_ref.read(file_info.filename)

                        # Write to destination directory with just the base filename
                        target_path = os.path.join(destination_dir, base_filename)
                        with open(target_path, "wb") as target_file:
                            target_file.write(file_data)

            # Extract each ZIP file with flattened structure
            extract_flat(blocks_zip_path, temp_dir)
            extract_flat(locations_zip_path, temp_dir)

        # Check if the required CSV files exist (either from download or already locally)
        if not all(
            os.path.exists(path) for path in blocks_csv_paths
        ) or not os.path.exists(locations_csv_path):
            log_error(
                logger,
                "[ERROR] Required CSV files not found. Cannot create geolocation database.",
            )
            return False

        log_info(
            logger,
            f"[INFO] Using geolocation data files: {blocks_csv_paths} and {locations_csv_path}",
        )

        # Step 3: Load the country locations data into a dictionary
        log_info(logger, "[INFO] Loading country locations data...")
        locations = {}
        with open(locations_csv_path, "r", encoding="utf-8") as locations_file:
            reader = csv.DictReader(locations_file, strict=True)
            if not {"geoname_id", "country_name"}.issubset(reader.fieldnames or []):
                raise ValueError("MaxMind locations CSV is missing required columns")
            for row in reader:
                if (
                    None in row
                    or row.get("country_name") is None
                    or not row.get("geoname_id")
                ):
                    raise ValueError("Malformed MaxMind locations row")
                geoname_id = row["geoname_id"]
                country_name = row.get("country_name", "")
                locations[geoname_id] = country_name

        # Prepare the complete country snapshot before changing the database.
        log_info(
            logger, "[INFO] Populating the SQLite database with country blocks data..."
        )
        geolocation_batch = []
        for blocks_csv_path in blocks_csv_paths:
            with open(blocks_csv_path, "r", encoding="utf-8") as blocks_file:
                reader = csv.DictReader(blocks_file, strict=True)
                if not {"network", "geoname_id"}.issubset(reader.fieldnames or []):
                    raise ValueError(
                        f"MaxMind blocks CSV is missing required columns: {blocks_csv_path}"
                    )
                previous_count = len(geolocation_batch)
                for row in reader:
                    if None in row or row.get("geoname_id") is None:
                        raise ValueError("Malformed MaxMind blocks row")
                    network = str(ipaddress.ip_network(row["network"], strict=False))
                    start_ip, end_ip, netmask = ip_network_to_range(network)

                    country_name = locations.get(row.get("geoname_id"))
                    geolocation_batch.append(
                        (network, start_ip, end_ip, netmask, country_name)
                    )
                if len(geolocation_batch) == previous_count:
                    raise ValueError(
                        f"MaxMind blocks CSV contains no networks: {blocks_csv_path}"
                    )
        if not geolocation_batch or not locations:
            raise ValueError("MaxMind snapshot contains no country data")

        # After processing CSV files, add LOCAL_NETWORKS
        log_info(logger, "[INFO] Adding LOCAL_NETWORKS to geolocation database...")
        local_networks_batch = []

        other_networks_set = set()
        for site_name, network in get_other_networks(config_dict):
            network = str(ipaddress.ip_network(network, strict=False))
            start_ip, end_ip, netmask = ip_network_to_range(network)
            if start_ip is not None:
                local_networks_batch.append(
                    (network, start_ip, end_ip, netmask, site_name)
                )
                other_networks_set.add(network)

        for network in LOCAL_NETWORKS:
            network = str(ipaddress.ip_network(network, strict=False))
            if network in other_networks_set:
                continue  # Skip if already in other_networks
            start_ip, end_ip, netmask = ip_network_to_range(network)
            if start_ip is None:
                continue
            local_networks_batch.append((network, start_ip, end_ip, netmask, SITE))

        local_networks_batch.append(
            ("224.0.0.0/4", "3758096384", "4026531839", "4", "Multicast")
        )
        local_networks_batch.append(
            ("ff00::/8", *ip_network_to_range("ff00::/8"), "Multicast")
        )
        log_info(logger, "[INFO] Adding Other Networks to geolocation database...")

        geolocation_batch.extend(local_networks_batch)
        if not replace_geolocation_records(geolocation_batch):
            return False

        log_info(logger, "[INFO] Geolocation database created successfully.")
        return True

    except (OSError, csv.Error, ValueError, zipfile.BadZipFile) as e:
        log_error(logger, f"[ERROR] Error creating geolocation database: {e}")
        return False


def load_geolocation_data():
    """
    Load geolocation data from the database into memory.

    Returns:
        list: A list of tuples containing (network, country_name).
    """
    geolocation_data = []

    geolocation_data = get_all_geolocations()
    return geolocation_data


def lookup_ip_country(ip_address):
    """
    Look up the country for a given IP address by converting it to an integer
    and finding which geolocation range it falls within.

    Args:
        ip_address (str): The IP address to look up

    Returns:
        str: The country name, or None if not found
    """
    logger = logging.getLogger(__name__)

    try:
        # Convert IP address to integer using the utility function
        ip_int = ip_to_int(ip_address)

        if ip_int is None:
            log_error(logger, f"[ERROR] Invalid IP address format: {ip_address}")
            return None

        result = get_country_by_ip_int(
            ip_int, ip_version=ipaddress.ip_address(ip_address).version
        )

        if result:
            return result
        else:
            log_info(logger, f"[INFO] No country found for IP address: {ip_address}")
            return None

    except Exception as e:
        log_error(logger, f"[ERROR] Error looking up country for IP {ip_address}: {e}")
        return None
