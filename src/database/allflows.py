import logging
import sqlite3
from datetime import datetime, timedelta
from functools import lru_cache

from src.const import CONST_DEAD_CONNECTION_LOOKBACK_DAYS
from src.database.core import connect_to_db, disconnect_from_db, run_timed_query
from src.utils.ignorelist import build_ignorelist_flow_filter
from src.utils.locallogging import log_error, log_info
from src.utils.network import is_ip_in_range


def update_all_flows(rows, config_dict):
    """Update allflows.db with the rows from newflows.db."""
    logger = logging.getLogger(__name__)
    conn = connect_to_db("allflows")
    total_packets = 0
    total_bytes = 0

    if conn:
        try:
            allflows_cursor = conn.cursor()
            for row in rows:
                (
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    packets,
                    bytes_,
                    flow_start,
                    flow_end,
                    last_seen,
                    times_seen,
                    tags,
                ) = row
                total_packets += packets
                total_bytes += bytes_

                allflows_cursor.execute(
                    """
                    INSERT INTO allflows (
                        src_ip, dst_ip, src_port, dst_port, protocol, packets, bytes, flow_start, flow_end, times_seen, last_seen, tags
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(src_ip, dst_ip, src_port, dst_port, protocol)
                    DO UPDATE SET
                        packets = packets + excluded.packets,
                        bytes = bytes + excluded.bytes,
                        flow_start = MIN(flow_start, excluded.flow_start),
                        flow_end = MAX(flow_end, excluded.flow_end),
                        times_seen = times_seen + excluded.times_seen,
                        last_seen = MAX(last_seen, excluded.last_seen),
                        tags = excluded.tags
                """,
                    (
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        protocol,
                        packets,
                        bytes_,
                        flow_start,
                        flow_end,
                        times_seen,
                        last_seen,
                        tags,
                    ),
                )
            conn.commit()
            log_info(logger, f"[INFO] Updated allflows with {len(rows)} rows.")
        except sqlite3.Error as e:
            log_error(logger, f"[ERROR] Error updating allflows: {e}")
        finally:
            disconnect_from_db(conn)
        log_info(
            logger,
            f"[INFO] Latest collection results packets: {total_packets} for bytes {total_bytes}",
        )


def update_tag_to_allflows(
    table_name, tag, src_ip, dst_ip, dst_port, protocol, local_networks
):
    """
    Tag eligible members of a normalized local-source four-tuple last seen
    within the dead-connection lookback window.

    Args:
        table_name (str): The table name.
        tag (str): The tag to add.
        src_ip (str): The source IP address.
        dst_ip (str): The destination IP address.
        dst_port (int): The destination port.
        protocol (int): The connection protocol.
        local_networks: Configured local network CIDRs.

    Returns:
        bool: True if the update was successful, False otherwise.
    """
    logger = logging.getLogger(__name__)
    conn = connect_to_db(table_name)
    if not conn:
        log_error(logger, "[ERROR] Unable to connect to table: allflows")

    try:
        cursor = conn.cursor()

        cursor.execute(
            f"""
            UPDATE {table_name}
            SET tags = COALESCE(tags, '') || ?
            WHERE (
                (src_ip = ? AND dst_ip = ? AND dst_port = ?
                 AND src_port > dst_port)
                OR
                (? AND src_ip = ? AND dst_ip = ? AND src_port = ?
                 AND dst_port > src_port)
            )
            AND protocol = ?
            AND packets > 0
            AND last_seen >= ?
            AND tags NOT LIKE '%DeadConnectionDetection%'
            AND tags NOT LIKE '%Broadcast;%'
            AND tags NOT LIKE '%Multicast;%'
            AND tags NOT LIKE '%LinkLocal;%'
            AND INSTR(COALESCE(tags, ''), ?) = 0
            """,
            (
                tag,
                src_ip,
                dst_ip,
                dst_port,
                not is_ip_in_range(dst_ip, local_networks),
                dst_ip,
                src_ip,
                dst_port,
                protocol,
                (
                    datetime.now()
                    - timedelta(days=CONST_DEAD_CONNECTION_LOOKBACK_DAYS)
                ).strftime("%Y-%m-%d %H:%M:%S"),
                tag,
            ),
        )
        conn.commit()

        log_info(
            logger,
            f"[INFO] Tag '{tag}' added to connection: {src_ip} -> {dst_ip}:{dst_port}",
        )
        return True
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Failed to add tag to flow: {e}")
        return False
    finally:
        disconnect_from_db(conn)


def get_flows_by_source_ip(src_ip):
    """
    Retrieve all flows from a specific source IP address, grouped by destination.

    Args:
        src_ip (str): The source IP address to search for

    Returns:
        list: A list of dictionaries containing aggregated flow data for each destination,
              ordered by total_bytes in descending order.
              Returns an empty list if no data is found or an error occurs.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the allflows database
        conn = connect_to_db("allflows")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to allflows database.")
            return []

        cursor = conn.cursor()

        # Query all flows from the specified source IP using run_timed_query
        query = """
         SELECT dst_ip, dst_port, protocol,
                   sum(times_seen) as flow_count,
                   SUM(packets) as total_packets,
                   SUM(bytes) as total_bytes,
                   MAX(last_seen) as last_flow,
                   MIN(flow_start) as first_flow
            FROM allflows
            WHERE src_ip = ?
            GROUP BY dst_ip, dst_port, protocol
            ORDER BY total_bytes DESC
        """
        rows, _ = run_timed_query(
            cursor,
            query,
            params=(src_ip,),
            description="get_flows_by_source_ip",
            fetch_all=True,
        )

        # log_info(logger, f"[INFO] Retrieved {len(rows)} flow records for source IP {src_ip}.")
        return rows

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error while retrieving flows for source IP {src_ip}: {e}",
        )
        return []
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error while retrieving flows for source IP {src_ip}: {e}",
        )
        return []
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_dead_connections_from_database(local_networks):
    """
    Identify potential dead connections in the network by finding flows that have
    traffic in one direction but not in the reverse direction. Normalize before
    filtering source port > destination port and grouping by source IP,
    destination IP, destination port, and protocol. Only candidates last seen
    within seven days contribute to groups; their counters remain lifetime
    totals. Matching reverse packets from any retained date exclude the entire
    group. Ignore-list tags do not exclude candidates.

    Args:
        local_networks: Configured local network CIDRs. Results always have a
            local source, swapping both IPs and ports if only the destination
            is local. Local-to-local flows retain their stored direction;
            flows with no local endpoint are excluded.

    Returns:
        list: Standard twelve-field flow tuples: source IP, destination IP,
              source port, destination port, protocol, packets, bytes,
              flow_start, flow_end, last_seen, times_seen, and tags.
              The source-port slot is 0 because the group has no single source
              port. Packet/byte counters retain the stored traffic direction.
              Returns an empty list if no data is found or an error occurs.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the allflows database
        conn = connect_to_db("allflows")
        if not conn:
            log_error(logger, "[ERROR] Unable to connect to allflows database.")
            return []

        cursor = conn.cursor()

        @lru_cache(maxsize=65536)
        def is_local_ip(ip):
            return is_ip_in_range(ip, local_networks)

        conn.create_function("is_local_ip", 1, is_local_ip)

        # Use run_timed_query for the complex query to identify potential dead connections
        query = """
            WITH ConnectionPairs AS (
                SELECT
                    a1.src_ip AS initiator_ip,
                    a1.dst_ip AS responder_ip,
                    a1.src_port AS initiator_port,
                    a1.dst_port AS responder_port,
                    a1.protocol,
                    a1.packets AS forward_packets,
                    a1.bytes AS forward_bytes,
                    a1.tags AS row_tags,
                    COALESCE(a2.packets, 0) AS reverse_packets,
                    COALESCE(a2.bytes, 0) AS reverse_bytes
                FROM allflows a1
                LEFT JOIN allflows a2 ON
                    a2.src_ip = a1.dst_ip
                    AND a2.dst_ip = a1.src_ip
                    AND a2.src_port = a1.dst_port
                    AND a2.dst_port = a1.src_port
                    AND a2.protocol = a1.protocol
                WHERE a1.protocol = 6
                    AND a1.packets > 0
                    AND a1.last_seen >= ?
                    AND (is_local_ip(a1.src_ip) OR is_local_ip(a1.dst_ip))
                    AND a1.tags NOT LIKE '%DeadConnectionDetection%'
                    AND a1.tags NOT LIKE '%Broadcast;%'
                    AND a1.tags NOT LIKE '%Multicast;%'
                    AND a1.tags NOT LIKE '%LinkLocal;%'
                    AND a1.dst_ip NOT LIKE '224.%'
                    AND a1.dst_ip NOT LIKE '239.%'
                    AND a1.dst_ip NOT LIKE '255.%'
            ),
            Normalized AS (
                SELECT
                    CASE WHEN is_local_ip(initiator_ip)
                         THEN initiator_ip ELSE responder_ip END AS src_ip,
                    CASE WHEN is_local_ip(initiator_ip)
                         THEN responder_ip ELSE initiator_ip END AS dst_ip,
                    CASE WHEN is_local_ip(initiator_ip)
                         THEN initiator_port ELSE responder_port END AS src_port,
                    CASE WHEN is_local_ip(initiator_ip)
                         THEN responder_port ELSE initiator_port END AS dst_port,
                    protocol,
                    row_tags,
                    forward_packets,
                    reverse_packets,
                    forward_bytes,
                    reverse_bytes
                FROM ConnectionPairs
            )
            SELECT
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                COUNT(*) AS connection_count,
                SUM(forward_packets) AS f_packets,
                SUM(reverse_packets) AS r_packets,
                SUM(forward_bytes) AS f_bytes,
                SUM(reverse_bytes) AS r_bytes,
                GROUP_CONCAT(row_tags, '') AS tags
            FROM Normalized
            WHERE src_port > dst_port
            GROUP BY src_ip, dst_ip, dst_port, protocol
            HAVING f_packets > 2 AND r_packets < 1
            ORDER BY src_ip, dst_ip, dst_port, protocol
        """
        raw_rows, _ = run_timed_query(
            cursor,
            query,
            params=(
                (
                    datetime.now()
                    - timedelta(days=CONST_DEAD_CONNECTION_LOOKBACK_DAYS)
                ).strftime("%Y-%m-%d %H:%M:%S"),
            ),
            description="get_dead_connections_from_database",
            fetch_all=True,
        )

        # Restructure rows to match required field order
        restructured_rows = []
        for row in raw_rows:
            initiator_ip = row[0]  # src_ip
            responder_ip = row[1]  # dst_ip
            responder_port = row[2]  # dst_port
            protocol = row[3]
            tags = row[9]
            packets = row[5]  # forward_packets
            bytes_ = row[7]  # forward_bytes

            # Create default values for missing fields
            current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            flow_start = current_time  # Placeholder
            flow_end = current_time  # Placeholder
            last_seen = current_time  # Placeholder
            times_seen = row[4]  # Grouped record count

            # Create a restructured row with the requested field order
            restructured_row = (
                initiator_ip,  # src_ip
                responder_ip,  # dst_ip
                0,  # No single source port exists for an aggregated group.
                responder_port,  # dst_port
                protocol,  # protocol
                packets,  # packets
                bytes_,  # bytes
                flow_start,  # flow_start
                flow_end,  # flow_end
                last_seen,  # last_seen
                times_seen,  # times_seen
                tags,  # tags
            )
            restructured_rows.append(restructured_row)

        log_info(
            logger,
            f"[INFO] Identified {len(restructured_rows)} potential dead connections.",
        )
        return restructured_rows

    except sqlite3.Error as e:
        log_error(
            logger, f"[ERROR] Database error while querying dead connections: {e}"
        )
        return []
    except Exception as e:
        log_error(
            logger, f"[ERROR] Unexpected error while querying dead connections: {e}"
        )
        return []
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_tag_statistics(local_ip):
    """
    Retrieve statistics about tags used in the allflows table for a specific IP address,
    using a recursive query to split multi-tag entries into individual tags.

    Args:
        local_ip (str): The IP address to filter results by (as source or destination)

    Returns:
        dict: A dictionary with tags as keys and statistics as values (count, first_seen, last_seen).
              Returns an empty dictionary if no data is found or an error occurs.
    """
    logger = logging.getLogger(__name__)

    try:
        # Connect to the database
        conn = connect_to_db("allflows")
        if not conn:
            log_error(
                logger, "[ERROR] Unable to connect to database for tag statistics."
            )
            return {}

        conn.create_function("TRIM", 1, lambda x: x.strip() if x else "")
        cursor = conn.cursor()

        # Use run_timed_query for the recursive query
        query = """
         WITH RECURSIVE split_tags(src_ip, dst_ip, flow_start, last_seen, tag, rest) AS (
              SELECT
                src_ip,
                dst_ip,
                flow_start,
                last_seen,
                '',                     -- Initial tag (empty)
                tags || ';'             -- Append semicolon to simplify parsing
              FROM allflows
              WHERE tags IS NOT NULL
                AND tags != ''
                AND (src_ip = ? OR dst_ip = ?)  -- Filter by local_ip

              UNION ALL

              SELECT
                src_ip,
                dst_ip,
                flow_start,
                last_seen,
                TRIM(substr(rest, 0, instr(rest, ';'))),
                substr(rest, instr(rest, ';') + 1)
              FROM split_tags
              WHERE rest != ''
            )
            SELECT
              tag,
              COUNT(*) as occurrence_count,
              datetime(MIN(flow_start), 'localtime') as first_seen,
              datetime(MAX(last_seen), 'localtime') as last_seen
            FROM split_tags
            WHERE tag != ''
            GROUP BY tag
            ORDER BY occurrence_count DESC
        """

        # Execute the query and time it
        rows, execution_time = run_timed_query(
            cursor,
            query,
            params=(
                local_ip,
                local_ip,
            ),  # Pass local_ip twice for src_ip and dst_ip conditions
            description="get_tag_statistics",
            fetch_all=True,
        )

        # Create dictionary mapping tag -> statistics
        tag_stats = {}
        for tag, count, first_seen, last_seen in rows:
            tag = tag.strip()
            if tag:  # Skip empty tags
                tag_stats[tag] = {
                    "count": count,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                }

        log_info(
            logger,
            f"[INFO] Retrieved statistics for {len(tag_stats)} unique tags for IP {local_ip} in {execution_time:.2f} ms",
        )
        return tag_stats

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error while retrieving tag statistics for IP {local_ip}: {e}",
        )
        return {}
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error while retrieving tag statistics for IP {local_ip}: {e}",
        )
        return {}
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def apply_ignorelist_entry(ignorelist_id, src_ip, dst_ip, dst_port, protocol):
    """
    Apply an ignorelist entry by updating matching flows and removing matching alerts.

    Args:
        ignorelist_id (str): The unique identifier for the ignorelist entry
        src_ip (str): Source IP address (supports * wildcard)
        dst_ip (str): Destination IP address (supports * wildcard)
        dst_port (str): Service port on dst_ip, including replies (supports * wildcard)
        protocol (str): Protocol (e.g., 'tcp', 'udp', supports * wildcard)

    Returns:
        int: flows_updated - Count of affected flows
    """
    logger = logging.getLogger(__name__)
    flows_updated = 0

    # Create the tag to add to flows
    ignore_tag = f"IgnoreList_{ignorelist_id};"

    try:
        # 1. Update matching flows in allflows table
        conn_flows = connect_to_db("allflows")
        if not conn_flows:
            log_error(logger, "[ERROR] Unable to connect to allflows database.")
            return 0

        cursor_flows = conn_flows.cursor()

        flow_where_clause, flow_params = build_ignorelist_flow_filter(
            src_ip, dst_ip, dst_port, protocol
        )

        # Update query - handle tags field (could be NULL or empty)
        update_query = f"""
            UPDATE allflows
            SET tags = CASE
                WHEN tags IS NULL OR tags = '' THEN ?
                WHEN tags LIKE ? THEN tags  -- Already has the tag
                ELSE tags || ?  -- Append the tag
            END
            WHERE {flow_where_clause}
        """

        # Add parameters for the SET clause
        all_flow_params = [
            ignore_tag,  # For NULL or empty tags
            f"%{ignore_tag}%",  # For LIKE check
            ignore_tag,  # For appending
            *flow_params,  # For WHERE conditions
        ]

        cursor_flows.execute(update_query, all_flow_params)
        flows_updated = cursor_flows.rowcount
        conn_flows.commit()

        log_info(
            logger,
            f"[INFO] Applied ignorelist entry {ignorelist_id}: Updated {flows_updated} flows",
        )
        return flows_updated

    except sqlite3.Error as e:
        log_error(
            logger,
            f"[ERROR] Database error while applying ignorelist entry {ignorelist_id}: {e}",
        )
        return 0
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Unexpected error while applying ignorelist entry {ignorelist_id}: {e}",
        )
        return 0
    finally:
        if "conn_flows" in locals() and conn_flows:
            disconnect_from_db(conn_flows)
