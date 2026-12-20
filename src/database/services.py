import logging
import sqlite3
import time

from src.database.core import connect_to_db, disconnect_from_db, replace_all_records
from src.utils.locallogging import log_error, log_info, log_warn


def get_services_by_port(port_number):
    """
    Retrieve service information for a specific port number.

    Args:
        port_number (int): The port number to query

    Returns:
        dict: A dictionary where keys are protocols (e.g., 'tcp', 'udp') and values
              are dictionaries containing 'service_name' and 'description'.
              Returns an empty dictionary if no services are found, or None on failure.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the services database
        conn = connect_to_db("services")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to services database.")
            return None

        cursor = conn.cursor()

        # Query services for the specified port
        cursor.execute(
            """
            SELECT protocol, service_name, description
            FROM services
            WHERE port_number = ?
        """,
            (port_number,),
        )

        rows = cursor.fetchall()

        # Format results as a dictionary
        services_dict = {}
        for row in rows:
            protocol = row[0]
            services_dict[protocol] = {"service_name": row[1], "description": row[2]}

        log_info(
            logger,
            f"[INFO] Retrieved {len(services_dict)} service entries for port {port_number}.",
        )
        return services_dict

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error while retrieving services for port {port_number}: {e}",
        )
        return None
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error while retrieving services for port {port_number}: {e}",
        )
        return None
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_all_services_database():
    """
    Retrieve all service information from the services table.

    Returns:
        list: A list of dictionaries containing service information with keys:
              'port_number', 'protocol', 'service_name', 'description'.
              Returns an empty list if no services found or an error occurs.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the services database
        conn = connect_to_db("services")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to services database.")
            return []

        cursor = conn.cursor()

        # Query all services
        cursor.execute(
            """
            SELECT port_number, protocol, service_name, description
            FROM services
            ORDER BY port_number, protocol
        """
        )

        rows = cursor.fetchall()

        log_info(
            logger, f"[INFO] Retrieved {len(rows)} service entries from the database."
        )
        return rows

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Database error while retrieving services: {e}")
        return []
    except Exception as e:
        log_error(logger, f"[ERROR] Unexpected error while retrieving services: {e}")
        return []
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def insert_service(port_number, protocol, service_name, description):
    """
    Insert or replace a service record in the services table.

    Args:
        port_number (int): The port number of the service
        protocol (str): The protocol (e.g., 'tcp', 'udp')
        service_name (str): The name of the service
        description (str): A description of the service

    Returns:
        bool: True if the insertion/update was successful, False otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the services database
        conn = connect_to_db("services")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to services database.")
            return False

        cursor = conn.cursor()

        # Insert or replace the service record
        cursor.execute(
            """
            INSERT OR REPLACE INTO services
            (port_number, protocol, service_name, description)
            VALUES (?, ?, ?, ?)
        """,
            (port_number, protocol, service_name, description),
        )

        # Commit the changes
        conn.commit()

        # log_info(logger, f"[INFO] Successfully inserted/updated service record for port {port_number}/{protocol}: {service_name}")
        return True

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Database error while inserting service record: {e}")
        return False
    except Exception as e:
        log_error(
            logger, f"[ERROR] Unexpected error while inserting service record: {e}"
        )
        return False
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def insert_services_bulk(service_records):
    """
    Insert or replace multiple service records in the services table in a single batch operation.

    Args:
        service_records (list): A list of tuples, where each tuple contains:
                               (port_number, protocol, service_name, description)

    Returns:
        tuple: (success, count) where:
               - success (bool): True if the operation was successful
               - count (int): Number of records inserted/updated
    """
    logger = logging.getLogger(__name__)

    if not service_records:
        log_warn(logger, "[WARN] No service records provided for bulk insert")
        return True, 0

    try:
        # Connect to the services database
        conn = connect_to_db("services")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to services database.")
            return False, 0

        cursor = conn.cursor()

        # Start time measurement
        start_time = time.time()

        # Batch insert or replace the service records
        cursor.executemany(
            """
            INSERT OR REPLACE INTO services
            (port_number, protocol, service_name, description)
            VALUES (?, ?, ?, ?)
        """,
            service_records,
        )

        # Commit the changes
        conn.commit()

        # Calculate execution time
        execution_time = (time.time() - start_time) * 1000
        record_count = len(service_records)

        log_info(
            logger,
            f"[INFO] Successfully bulk inserted/updated {record_count} service records in {execution_time:.2f} ms",
        )
        return True, record_count

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Database error during bulk service insert: {e}")
        return False, 0
    except Exception as e:
        log_error(logger, f"[ERROR] Unexpected error during bulk service insert: {e}")
        return False, 0
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def replace_services_records(rows):
    return replace_all_records(
        "services",
        """INSERT OR REPLACE INTO services
           (port_number, protocol, service_name, description) VALUES (?, ?, ?, ?)""",
        rows,
    )


def create_services_db():
    """Compatibility entry point for the shared IANA snapshot importer."""
    from src.integrations.services import create_services_db as import_services

    return import_services()
