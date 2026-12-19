import csv
import io
import logging
import sqlite3

import requests

from src.database.services import get_all_services_database, replace_services_records
from src.utils.locallogging import log_error, log_info


def create_services_db():
    """
    Downloads the IANA service names and port numbers CSV and stores it in the database
    as an atomic, validated snapshot.

    The function creates a 'services' table with columns:
    - port_number (integer)
    - protocol (string)
    - service_name (string)
    - description (string)
    """
    logger = logging.getLogger(__name__)

    # IANA services CSV URL
    csv_url = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"

    try:
        # Step 1: Download the CSV file
        log_info(
            logger, "[INFO] Downloading IANA service names and port numbers CSV..."
        )
        response = requests.get(csv_url, timeout=30)

        if response.status_code != 200:
            log_error(
                logger,
                f"[ERROR] Failed to download IANA services CSV: {response.status_code}",
            )
            return False

        # Step 2: Parse and insert the CSV data
        log_info(logger, "[INFO] Parsing and preparing IANA services data...")

        # Parse CSV
        csv_data = io.StringIO(response.text)
        reader = csv.DictReader(csv_data, strict=True)
        required_fields = {
            "Service Name",
            "Port Number",
            "Transport Protocol",
            "Description",
        }
        if not required_fields.issubset(reader.fieldnames or []):
            raise ValueError("IANA CSV is missing required columns")

        # Collect records for bulk insert
        service_records = []

        for row in reader:
            if None in row or any(row[field] is None for field in required_fields):
                raise ValueError("Malformed IANA CSV row")
            service_name = row.get("Service Name", "")
            port_number = row.get("Port Number", "")
            protocol = row.get("Transport Protocol", "")
            description = row.get("Description", "")

            # Skip rows without a port number or where port is a range
            if not port_number or "-" in port_number:
                continue

            port_int = int(port_number)
            if not 0 <= port_int <= 65535:
                raise ValueError(
                    f"Invalid IANA port/protocol: {port_number}/{protocol}"
                )
            service_records.append((port_int, protocol, service_name, description))

        if not service_records:
            raise ValueError("IANA feed contains no usable service records")
        if not replace_services_records(service_records):
            return False

        log_info(
            logger,
            f"[INFO] Successfully loaded {len(service_records)} IANA service entries into the database.",
        )
        return True

    except requests.RequestException as e:
        log_error(logger, f"[ERROR] Error downloading IANA services CSV: {e}")
        return False
    except (csv.Error, ValueError) as e:
        log_error(logger, f"[ERROR] Invalid IANA services snapshot: {e}")
        return False


def get_all_services():
    """
    Retrieves all service entries from the services database in a dictionary format
    for fast lookups.

    Returns:
        dict: A nested dictionary where:
            - The outer key is the port number
            - The inner key is the protocol (e.g., 'tcp', 'udp')
            - The value is a dict with 'service_name' and 'description'

        Example: {
            80: {
                'tcp': {'service_name': 'http', 'description': 'World Wide Web HTTP'},
                'udp': {'service_name': 'http', 'description': 'World Wide Web HTTP'}
            }
        }

        Returns an empty dictionary if an error occurs.
    """
    logger = logging.getLogger(__name__)

    rows = get_all_services_database()
    try:
        # Connect to the database

        # Convert rows to nested dictionary for fast lookups
        services_dict = {}
        for row in rows:
            port_number = row[0]
            protocol = row[1]
            service_name = row[2]
            description = row[3]

            # Create port entry if it doesn't exist
            if port_number not in services_dict:
                services_dict[port_number] = {}

            # Add protocol entry
            services_dict[port_number][protocol] = {
                "service_name": service_name,
                "description": description,
            }

        log_info(
            logger,
            f"[INFO] Retrieved services for {len(services_dict)} ports from src.database.",
        )
        return services_dict

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Database error while retrieving services: {e}")
        return {}
    except Exception as e:
        log_error(logger, f"[ERROR] Unexpected error retrieving services: {e}")
        return {}
