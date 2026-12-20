import json
import logging
import sqlite3
from contextlib import nullcontext

from src.const import (
    CONST_CREATE_IGNORELIST_SQL,
    CONST_CREATE_IGNORELIST_UPDATE_TRIGGER_SQL,
    TABLE_DB_MAP,
)
from src.database.alerts import delete_ignorelisted_alerts
from src.database.allflows import apply_ignorelist_entry
from src.database.configuration import get_local_network_cidrs
from src.database.core import connect_to_db, disconnect_from_db
from src.utils.locallogging import log_error, log_info, log_warn

_STALE_IGNORELIST_CTE = """
    WITH stale_entries AS (
        SELECT ignorelist_id, last_seen,
               CASE
                   WHEN last_seen IS NULL THEN 'unknown_last_seen'
                   ELSE 'inactive'
               END AS reason
        FROM ignorelist
        WHERE last_seen IS NULL
           OR julianday(last_seen) < julianday(datetime('now', 'localtime', '-30 days'))
    )
"""


def initialize_ignorelist_database():
    """Create or upgrade rule storage without backfilling observed activity."""
    logger = logging.getLogger(__name__)
    conn = None
    try:
        conn = sqlite3.connect(TABLE_DB_MAP["ignorelist"], timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(CONST_CREATE_IGNORELIST_SQL)
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(ignorelist)")}
            for name, definition in (
                ("first_seen", "TEXT"),
                ("last_seen", "TEXT"),
                ("times_seen", "INTEGER NOT NULL DEFAULT 0"),
                ("packets", "INTEGER NOT NULL DEFAULT 0"),
                ("bytes", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in columns:
                    conn.execute(
                        f"ALTER TABLE ignorelist ADD COLUMN {name} {definition}"
                    )
            conn.execute("DROP TRIGGER IF EXISTS ignorelist_revision_update")
            conn.execute(CONST_CREATE_IGNORELIST_UPDATE_TRIGGER_SQL)
        log_info(logger, "[INFO] Ignorelist schema initialized successfully")
    except sqlite3.Error as error:
        log_error(logger, f"[ERROR] Failed to initialize ignorelist schema: {error}")
        raise
    finally:
        if conn:
            disconnect_from_db(conn)


def update_ignorelist_activity(activity, conn=None):
    """Persist (first, last, records, packets, bytes) for each matched rule.

    A supplied connection must have the ignorelist DB attached as rule_activity;
    its transaction belongs to the caller.
    """
    if not activity:
        return
    owns_connection = conn is None
    table = "main.ignorelist" if owns_connection else "rule_activity.ignorelist"
    if owns_connection:
        conn = connect_to_db("ignorelist")
    if conn is None:
        raise sqlite3.OperationalError("Unable to connect to ignorelist database")
    try:
        with conn if owns_connection else nullcontext():
            conn.executemany(
                f"""
                UPDATE {table}
                SET first_seen = MIN(COALESCE(first_seen, ?), ?),
                    last_seen = MAX(COALESCE(last_seen, ?), ?),
                    times_seen = times_seen + ?,
                    packets = packets + ?,
                    bytes = bytes + ?
                WHERE ignorelist_id = ? AND ignorelist_enabled = 1
                """,
                [
                    (first, first, last, last, seen, packets, bytes_, identifier)
                    for identifier, (
                        first,
                        last,
                        seen,
                        packets,
                        bytes_,
                    ) in activity.items()
                ],
            )
    finally:
        if owns_connection:
            disconnect_from_db(conn)


def get_ignorelist_snapshot(if_none_match=None):
    """Return (ETag, rows), with rows=None when the client's policy is current."""
    conn = connect_to_db("ignorelist")
    if conn is None:
        raise sqlite3.OperationalError("Unable to connect to ignorelist database")
    try:
        # Pin both reads to one WAL snapshot, even if another instance commits.
        conn.execute("BEGIN")
        revision = conn.execute(
            "SELECT token FROM ignorelist_revision WHERE id = 1"
        ).fetchone()
        if revision is None:
            raise sqlite3.DatabaseError("Ignorelist revision is missing")
        etag = f'"ignorelist-{revision[0]}"'
        if if_none_match is not None and (
            if_none_match.strip() == "*"
            or any(
                candidate.strip() in (etag, "W/" + etag)
                for candidate in if_none_match.split(",")
            )
        ):
            return etag, None

        entries = conn.execute(
            """
            SELECT ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                   ignorelist_dst_port, ignorelist_protocol,
                   COALESCE(ignorelist_added, ignorelist_insert_date)
            FROM ignorelist
            WHERE ignorelist_enabled = 1
            ORDER BY ignorelist_id
            """
        ).fetchall()
        return etag, entries
    finally:
        disconnect_from_db(conn)


def get_ignorelist():
    """
    Retrieve active entries from the ignorelist database.

    Returns:
        list: List of tuples containing (alert_id, category, insert_date)
              Returns None if there's an error
    """
    logger = logging.getLogger(__name__)
    try:
        conn = connect_to_db("ignorelist")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to ignorelist database")
            return None

        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol
            FROM ignorelist
            WHERE ignorelist_enabled = 1
        """
        )
        ignorelist = cursor.fetchall()

        log_info(
            logger, f"[INFO] Retrieved {len(ignorelist)} active ignorelist entries"
        )

        return ignorelist

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error retrieving ignorelist entries: {e}")
        return None
    finally:
        if conn:
            disconnect_from_db(conn)


def import_ignorelists(config_dict):
    """
    Import ignorelist entries into the ignorelist database from a config_dict entry.

    Args:
        config_dict (dict): Configuration dictionary containing ignorelist entries.
                            Expected format: "IgnoreListEntries" -> JSON string of list of tuples
                            Each tuple: (src_ip, dst_ip, dst_port, protocol)
    """
    logger = logging.getLogger(__name__)
    ignorelist_entries_json = config_dict.get("IgnoreListEntries", "[]")
    if not ignorelist_entries_json:
        log_info(logger, "[INFO] No ignorelist entries found in config_dict.")
        return
    # print(f"[INFO] ignorelist_entries_json: {ignorelist_entries_json}")
    ignorelist_entries = json.loads(ignorelist_entries_json)

    if not ignorelist_entries:
        log_info(logger, "[INFO] No ignorelist entries found in config_dict.")
        return

    conn = connect_to_db("ignorelist")
    if not conn:
        log_error(logger, "[ERROR] Unable to connect to ignorelist database.")
        return

    try:
        cursor = conn.cursor()

        # Insert ignorelist entries into the database if they don't already exist
        for entry in ignorelist_entries:
            ignorelist_id, src_ip, dst_ip, dst_port, protocol = entry

            # Check if the ignorelist entry already exists
            cursor.execute(
                """
                SELECT COUNT(*) FROM ignorelist
                WHERE ignorelist_id = ? AND ignorelist_src_ip = ? AND ignorelist_dst_ip = ? AND ignorelist_dst_port = ? AND ignorelist_protocol = ?
            """,
                (ignorelist_id, src_ip, dst_ip, dst_port, protocol),
            )
            exists = cursor.fetchone()[0]

            if exists:
                log_info(logger, f"[INFO] IgnoreList entry already exists: {entry}")
                continue

            # Insert the new ignorelist entry
            cursor.execute(
                """
                INSERT INTO ignorelist (
                    ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol, ignorelist_enabled, ignorelist_added, ignorelist_insert_date
                ) VALUES (?, ?, ?, ?, ?, 1, datetime('now', 'localtime'), datetime('now', 'localtime'))
            """,
                (ignorelist_id, src_ip, dst_ip, dst_port, protocol),
            )

        conn.commit()
        log_info(
            logger,
            f"[INFO] Imported {len(ignorelist_entries)} ignorelist entries into the database.",
        )

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error importing ignorelist entries: {e}")
    finally:
        disconnect_from_db(conn)


def delete_ignorelist_entry(ignorelist_id):
    """
    Delete an entry from the ignorelist database.

    Args:
        ignorelist_id (str): The ID of the ignorelist entry to delete

    Returns:
        bool | None: True if deleted, False if not found, or None on failure.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the ignorelist database
        conn = connect_to_db("ignorelist")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to ignorelist database.")
            return None

        cursor = conn.cursor()

        # Delete the ignorelist entry
        cursor.execute(
            "DELETE FROM ignorelist WHERE ignorelist_id = ?", (ignorelist_id,)
        )

        # Check if a row was affected
        if cursor.rowcount > 0:
            conn.commit()
            log_info(
                logger,
                f"[INFO] Successfully deleted ignorelist entry with ID: {ignorelist_id}",
            )
            return True
        else:
            log_warn(
                logger,
                f"[WARN] No ignorelist entry found with ID {ignorelist_id} to delete",
            )
            return False

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error while deleting ignorelist entry {ignorelist_id}: {e}",
        )
        return None
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error while deleting ignorelist entry {ignorelist_id}: {e}",
        )
        return None
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_stale_ignorelist_entries():
    """Preview rules with null last_seen or activity older than 30 days."""
    conn = connect_to_db("ignorelist")
    if conn is None:
        raise sqlite3.OperationalError("Unable to connect to ignorelist database")
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            _STALE_IGNORELIST_CTE
            + """
            SELECT i.ignorelist_id, i.ignorelist_src_ip AS src_ip,
                   i.ignorelist_dst_ip AS dst_ip, i.ignorelist_dst_port AS dst_port,
                   i.ignorelist_protocol AS protocol,
                   COALESCE(i.ignorelist_added, i.ignorelist_insert_date) AS added,
                   i.ignorelist_enabled AS enabled, s.last_seen, s.reason,
                   i.times_seen, i.packets, i.bytes
            FROM ignorelist AS i
            JOIN stale_entries AS s ON s.ignorelist_id = i.ignorelist_id
            ORDER BY i.ignorelist_id
            """
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        disconnect_from_db(conn)


def delete_stale_ignorelist_entries():
    """Delete rules with null last_seen or activity older than 30 days."""
    logger = logging.getLogger(__name__)
    conn = None
    try:
        conn = connect_to_db("ignorelist")
        if not conn:
            raise sqlite3.OperationalError("Unable to connect to ignorelist database")

        cursor = conn.cursor()
        cursor.execute(
            _STALE_IGNORELIST_CTE
            + """
            DELETE FROM ignorelist
            WHERE ignorelist_id IN (SELECT ignorelist_id FROM stale_entries)
            """
        )
        deleted_count = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
        log_info(logger, f"[INFO] Deleted {deleted_count} stale ignorelist entries")
        return deleted_count
    except sqlite3.Error as error:
        if conn:
            conn.rollback()
        log_error(logger, f"[ERROR] Failed to delete stale ignorelist entries: {error}")
        raise
    finally:
        if conn:
            disconnect_from_db(conn)


def insert_ignorelist_entry(
    ignorelist_id, src_ip, dst_ip, dst_port, protocol, src_port=None
):
    """
    Insert a new entry into the ignorelist database.

    Args:
        ignorelist_id (str): A unique identifier for the ignorelist entry
        src_ip (str): Source IP address to ignore
        dst_ip (str): Destination IP address to ignore
        dst_port (str): Destination port to ignore
        protocol (str): Protocol to ignore (e.g., 'tcp', 'udp')

    Returns:
        bool: True if the insertion was successful, False otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the ignorelist database
        conn = connect_to_db("ignorelist")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to ignorelist database.")
            return False

        cursor = conn.cursor()

        log_info(logger, f"[DEBUG] {src_port}")

        if "NewOutboundDetection_Port" in ignorelist_id:
            ignorelist_id = f"AllowSourceOutbound_Destination:*_Port:{dst_port}_Protocol:{protocol}_Source:{src_ip}"
        elif "NewOutboundDetection_Destination" in ignorelist_id:
            ignorelist_id = f"AllowSourceOutbound_Destination:{dst_ip}_Port:*_Protocol:{protocol}_Source:{src_ip}"
        elif "LocalServerExposed" in ignorelist_id:
            log_info(
                logger,
                f"[INFO] Special handling: 'LocalServerExposed' found in ignorelist_id: {ignorelist_id}",
            )
            from src.database.configuration import get_config_settings
            from src.utils.tags import is_ip_in_range

            config_dict = get_config_settings()
            LOCAL_NETWORKS = get_local_network_cidrs(config_dict)
            if is_ip_in_range(src_ip, LOCAL_NETWORKS):
                dst_ip = src_ip
                dst_port = src_port
            src_ip = "*"
            ignorelist_id = f"LocalServerExposed_Source:*_DestIp:{dst_ip}_DstPort:{dst_port}_Protocol:{protocol}"
        else:
            ignorelist_id = f"AllowExactFlow_Source:{src_ip}_DestIp:{dst_ip}_DstPort:{dst_port}_Protocol:{protocol}"

        # Check if the entry already exists
        cursor.execute(
            """
            SELECT COUNT(*) FROM ignorelist
            WHERE ignorelist_id = ? AND ignorelist_src_ip = ? AND ignorelist_dst_ip = ?
            AND ignorelist_dst_port = ? AND ignorelist_protocol = ?
        """,
            (ignorelist_id, src_ip, dst_ip, dst_port, protocol),
        )

        exists = cursor.fetchone()[0]
        if exists:
            log_info(
                logger,
                f"[INFO] Ignorelist entry already exists with ID: {ignorelist_id}",
            )
        else:
            cursor.execute(
                """
                INSERT INTO ignorelist (
                    ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip, ignorelist_dst_port,
                    ignorelist_protocol, ignorelist_enabled, ignorelist_added, ignorelist_insert_date
                ) VALUES (?, ?, ?, ?, ?, 1, datetime('now', 'localtime'), datetime('now', 'localtime'))
            """,
                (ignorelist_id, src_ip, dst_ip, dst_port, protocol),
            )

            conn.commit()

        try:
            log_info(
                logger,
                f"[INFO] Applying ignorelist entry {ignorelist_id} to flow processing",
            )
            applied = apply_ignorelist_entry(
                ignorelist_id, src_ip, dst_ip, dst_port, protocol
            )
            if applied is None:
                return False
        except Exception as e:
            log_error(
                logger, f"[ERROR] Failed to apply ignorelist entry {ignorelist_id}: {e}"
            )
            return False

        try:
            log_info(
                logger, f"[INFO] Deleting ignorelisted alerts for entry {ignorelist_id}"
            )
            # Delete any existing alerts that match the ignorelist entry
            deleted_alerts = delete_ignorelisted_alerts(
                ignorelist_id, src_ip, dst_ip, dst_port, protocol
            )
            if deleted_alerts is None:
                return False
        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to delete ignorelisted alerts for entry {ignorelist_id}: {e}",
            )
            return False

        log_info(
            logger,
            f"[INFO] Successfully applied ignorelist entry with ID: {ignorelist_id}",
        )
        return True

    except sqlite3.Error as e:
        log_error(
            logger, f"[ERROR] Database error while inserting ignorelist entry: {e}"
        )
        return False
    except Exception as e:
        log_error(
            logger, f"[ERROR] Unexpected error while inserting ignorelist entry: {e}"
        )
        return False
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_ignorelist_for_ip(local_ip):
    """
    Retrieve active ignorelist entries for a specific local IP address,
    including stored rule activity and counters.

    Args:
        local_ip (str): The local IP address to filter by.

    Returns:
        list: List of dictionaries containing ignorelist entries with flow statistics
              for the specified local IP address.
              Returns an empty list if no entries are found.
        Database and query failures are raised to the API handler.
    """
    logger = logging.getLogger(__name__)
    result = []

    try:
        # Connect to the ignorelist database
        conn = connect_to_db("ignorelist")
        if not conn:
            log_error(
                logger,
                f"[ERROR] Unable to connect to ignorelist database for IP {local_ip}",
            )
            raise sqlite3.OperationalError("Unable to connect to ignorelist database")

        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                   ignorelist_dst_port, ignorelist_protocol, first_seen, last_seen,
                   times_seen, packets, bytes
            FROM ignorelist
            WHERE ignorelist_enabled = 1 AND (ignorelist_src_ip = ? OR ignorelist_dst_ip = ?)
        """,
            (local_ip, local_ip),
        )

        ignorelist_entries = cursor.fetchall()

        if not ignorelist_entries:
            log_info(logger, f"[INFO] No ignorelist entries found for IP {local_ip}")
            return result

        # Create enhanced entries with statistics
        for entry in ignorelist_entries:
            (
                ignorelist_id,
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                first_seen,
                last_seen,
                times_seen,
                packets,
                bytes_,
            ) = entry

            # Create enhanced entry
            enhanced_entry = {
                "id": ignorelist_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "times_seen": times_seen,
                "packets": packets,
                "bytes": bytes_,
                "first_seen": first_seen,
                "last_seen": last_seen,
            }

            result.append(enhanced_entry)

        log_info(
            logger,
            f"[INFO] Retrieved {len(result)} enhanced ignorelist entries for IP {local_ip}",
        )
        return result

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error retrieving ignorelist for IP {local_ip}: {e}",
        )
        raise
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error retrieving ignorelist for IP {local_ip}: {e}",
        )
        raise
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def whitelist_approved_dns_servers(config_dict):
    """
    Create whitelist entries (in ignorelist table) for approved DNS servers.
    For each approved local DNS server, create whitelist entries with all
    approved authoritative DNS servers.

    Args:
        config_dict (dict): Configuration dictionary containing approved DNS server lists

    Returns:
        bool: True if operation was successful, False otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        # Get the lists of approved DNS servers
        APPROVED_LOCAL_DNS_SERVERS_LIST = set(
            config_dict.get("ApprovedLocalDnsServersList", "").split(",")
        )
        APPROVED_AUTHORITY_DNS_SERVERS_LIST = set(
            config_dict.get("ApprovedAuthoritativeDnsServersList", "").split(",")
        )

        if (
            not APPROVED_LOCAL_DNS_SERVERS_LIST
            or not APPROVED_AUTHORITY_DNS_SERVERS_LIST
        ):
            log_info(
                logger,
                "[INFO] One or both DNS server lists are empty. No whitelists to create.",
            )
            return True

        # Track success
        all_succeeded = True
        whitelists_created = 0

        # For each local DNS server
        for local_server in APPROVED_LOCAL_DNS_SERVERS_LIST:
            # For each authoritative DNS server
            for auth_server in APPROVED_AUTHORITY_DNS_SERVERS_LIST:
                # Create whitelist entries for UDP (protocol 17) and TCP (protocol 6)
                for protocol_number in ["6", "17"]:
                    # Create a unique ID for the whitelist entry
                    whitelist_id = f"dns_whitelist_{local_server}_to_{auth_server}_{protocol_number}"

                    # Create the whitelist entry (using ignorelist)
                    success = insert_ignorelist_entry(
                        whitelist_id,
                        local_server,  # source IP
                        auth_server,  # destination IP
                        "53",  # destination port (DNS)
                        protocol_number,  # protocol
                    )

                    if success:
                        whitelists_created += 1
                    else:
                        all_succeeded = False
                        log_error(
                            logger,
                            f"[ERROR] Failed to create DNS whitelist from {local_server} to {auth_server} for {protocol_number}",
                        )

        log_info(logger, f"[INFO] Created {whitelists_created} DNS whitelist entries")
        return all_succeeded

    except json.JSONDecodeError as e:
        log_error(logger, f"[ERROR] Invalid JSON in DNS server lists: {e}")
        return False
    except Exception as e:
        log_error(logger, f"[ERROR] Error creating DNS whitelists: {e}")
        return False


def whitelist_approved_ntp_servers(config_dict):
    """
    Create whitelist entries (in ignorelist table) for approved NTP servers.
    For each approved local NTP server, create whitelist entries with all
    approved stratum NTP servers.

    Args:
        config_dict (dict): Configuration dictionary containing approved NTP server lists

    Returns:
        bool: True if operation was successful, False otherwise
    """
    logger = logging.getLogger(__name__)

    try:
        # Get the lists of approved NTP servers
        APPROVED_LOCAL_NTP_SERVERS_LIST = set(
            config_dict.get("ApprovedLocalNtpServersList", "").split(",")
        )
        APPROVED_STRATUM_NTP_SERVERS_LIST = set(
            config_dict.get("ApprovedNtpStratumServersList", "").split(",")
        )

        # Remove empty strings that might result from splitting
        APPROVED_LOCAL_NTP_SERVERS_LIST = {
            s for s in APPROVED_LOCAL_NTP_SERVERS_LIST if s.strip()
        }
        APPROVED_STRATUM_NTP_SERVERS_LIST = {
            s for s in APPROVED_STRATUM_NTP_SERVERS_LIST if s.strip()
        }

        if not APPROVED_LOCAL_NTP_SERVERS_LIST or not APPROVED_STRATUM_NTP_SERVERS_LIST:
            log_info(
                logger,
                "[INFO] One or both NTP server lists are empty. No whitelists to create.",
            )
            return True

        # Track success
        all_succeeded = True
        whitelists_created = 0

        # For each local NTP server
        for local_server in APPROVED_LOCAL_NTP_SERVERS_LIST:
            # For each stratum NTP server
            for stratum_server in APPROVED_STRATUM_NTP_SERVERS_LIST:
                # Create whitelist entries for UDP (protocol 17) and TCP (protocol 6)
                for protocol_number in ["17"]:
                    # Create a unique ID for the whitelist entry
                    whitelist_id = f"ntp_whitelist_{local_server}_to_{stratum_server}_{protocol_number}"

                    # Create the whitelist entry (using ignorelist)
                    success = insert_ignorelist_entry(
                        whitelist_id,
                        local_server,  # source IP
                        stratum_server,  # destination IP
                        "123",  # destination port (NTP)
                        protocol_number,  # protocol
                    )

                    if success:
                        whitelists_created += 1
                    else:
                        all_succeeded = False
                        log_error(
                            logger,
                            f"[ERROR] Failed to create NTP whitelist from {local_server} to {stratum_server} for {protocol_number}",
                        )

        log_info(logger, f"[INFO] Created {whitelists_created} NTP whitelist entries")
        return all_succeeded

    except Exception as e:
        log_error(logger, f"[ERROR] Error creating NTP whitelists: {e}")
        return False


def get_all_ignorelist_entries():
    """Return all active ignorelist entries with full details as a list of dicts."""
    logger = logging.getLogger(__name__)
    try:
        conn = connect_to_db("ignorelist")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to ignorelist database")
            return []
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                   ignorelist_dst_port, ignorelist_protocol,
                   ignorelist_description, ignorelist_added, ignorelist_insert_date
            FROM ignorelist
            WHERE ignorelist_enabled = 1
            ORDER BY ignorelist_insert_date DESC
            """
        )
        columns = [col[0] for col in cursor.description]
        rows = cursor.fetchall()
        return [dict(zip(columns, row)) for row in rows]
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error retrieving ignorelist entries: {e}")
        return []
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)
