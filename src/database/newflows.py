import json
import logging
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from src.const import CONST_SYNTHETICS_RETENTION_HOURS, TABLE_DB_MAP
from src.database.core import connect_to_db, disconnect_from_db
from src.database.ignorelist import update_ignorelist_activity
from src.utils.locallogging import log_error, log_info


class SyntheticFlowRow(list):
    """Keep the detector's twelve-column layout; provenance is not a flow tag."""

    def __init__(self, values, probe_id):
        super().__init__(values)
        self.probe_id = probe_id


def get_new_flows(clear=False, *, synthetic_limit=None, synthetic_after=""):
    """
    Retrieve all records from the flows table in the newflows database.

    Args:
        clear (bool): If True, delete returned real rows in the same transaction.
            Synthetic rows remain pending until successful pipeline completion.
        synthetic_limit (int, optional): Maximum pending probes to decode.
        synthetic_after (str): Resume after this probe ID, wrapping at the end.
            Real rows are never limited.

    Returns:
        list: A list of lists containing all flow records,
              or an empty list if an error occurs.
    """

    logger = logging.getLogger(__name__)
    conn = None

    try:
        # Connect to the newflows database
        conn = connect_to_db("newflows")
        if not conn:
            log_error(logger, "[ERROR] Failed to connect to newflows database")
            return []

        # Execute the query
        cursor = conn.cursor()
        if clear:
            # Take the write lock up front; Python's implicit transactions would not.
            conn.isolation_level = None
            cursor.execute("BEGIN IMMEDIATE")
        try:
            cursor.execute("SELECT * FROM newflows")
            rows = cursor.fetchall()
            cutoff = (
                int(time.time()) // 3600 - CONST_SYNTHETICS_RETENTION_HOURS + 1
            ) * 3600
            query = """SELECT probe_id, record FROM synthetic_newflows
                       WHERE sent_hour >= ? AND probe_id > ?
                       ORDER BY probe_id"""
            params = [cutoff, synthetic_after]
            if synthetic_limit is not None:
                query += " LIMIT ?"
                params.append(synthetic_limit)
            cursor.execute(query, params)
            pending = cursor.fetchall()
            remaining = (
                None if synthetic_limit is None else synthetic_limit - len(pending)
            )
            if synthetic_after and (remaining is None or remaining > 0):
                query = """SELECT probe_id, record FROM synthetic_newflows
                           WHERE sent_hour >= ? AND probe_id <= ?
                           ORDER BY probe_id"""
                params = [cutoff, synthetic_after]
                if remaining is not None:
                    query += " LIMIT ?"
                    params.append(remaining)
                cursor.execute(query, params)
                pending.extend(cursor.fetchall())
            synthetic_rows = [
                SyntheticFlowRow(json.loads(record), probe_id)
                for probe_id, record in pending
            ]
            if clear:
                cursor.execute("DELETE FROM newflows")
                cursor.execute("COMMIT")
        except Exception:
            if clear:
                cursor.execute("ROLLBACK")
            raise

        # Convert tuple rows to lists
        rows = [list(row) for row in rows] + synthetic_rows

        log_info(
            logger, f"[INFO] Retrieved {len(rows)} flow records from newflows database"
        )
        return rows

    except Exception as e:
        log_error(
            logger, f"[ERROR] Failed to retrieve flows from newflows database: {e}"
        )
        return []

    finally:
        # Ensure database connection is closed
        if conn:
            disconnect_from_db(conn)


def update_new_flows(records, ignorelist_activity=None):
    """Commit collected records and their rule activity in one transaction."""
    if not records:
        return

    conn = connect_to_db("newflows")
    if not conn:
        raise sqlite3.OperationalError("Failed to connect to newflows database")

    try:
        if ignorelist_activity:
            path = Path(TABLE_DB_MAP["ignorelist"]).resolve()
            if not path.is_file():
                raise sqlite3.OperationalError("Ignorelist database does not exist")
            conn.execute("ATTACH DATABASE ? AS rule_activity", (str(path),))
        with conn:
            update_ignorelist_activity(ignorelist_activity, conn)
            synthetic = [r for r in records if "_synthetic_probe" in r]
            records = [r for r in records if "_synthetic_probe" not in r]
            conn.executemany(
                "INSERT OR IGNORE INTO synthetic_newflows(probe_id, sent_hour, record) VALUES (?, ?, ?)",
                [
                    (
                        r["_synthetic_probe"][0],
                        r["_synthetic_probe"][1],
                        json.dumps(
                            [
                                r["src_ip"],
                                r["dst_ip"],
                                r["src_port"],
                                r["dst_port"],
                                r["protocol"],
                                r["packets"],
                                r["bytes"],
                                r.get("flow_start")
                                or datetime.fromtimestamp(r["start_time"]).strftime(
                                    "%Y-%m-%d %H:%M:%S"
                                ),
                                r.get("flow_end")
                                or datetime.fromtimestamp(r["end_time"]).strftime(
                                    "%Y-%m-%d %H:%M:%S"
                                ),
                                datetime.fromtimestamp(r["last_seen"]).strftime(
                                    "%Y-%m-%d %H:%M:%S"
                                ),
                                1,
                                r["tags"],
                            ]
                        ),
                    )
                    for r in synthetic
                ],
            )
            conn.executemany(
                """
        INSERT INTO newflows (
            src_ip, dst_ip, src_port, dst_port, protocol, packets, bytes, flow_start, flow_end, last_seen, times_seen, tags
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1,?)
        ON CONFLICT(src_ip, dst_ip, src_port, dst_port, protocol)
        DO UPDATE SET
            packets = packets + excluded.packets,
            bytes = bytes + excluded.bytes,
            flow_start = MIN(flow_start, excluded.flow_start),
            flow_end = MAX(flow_end, excluded.flow_end),
            last_seen = MAX(last_seen, excluded.last_seen),
            times_seen = times_seen + 1
    """,
                [
                    (
                        r["src_ip"],
                        r["dst_ip"],
                        r["src_port"],
                        r["dst_port"],
                        r["protocol"],
                        r["packets"],
                        r["bytes"],
                        r.get("flow_start")
                        or datetime.fromtimestamp(r["start_time"]).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        r.get("flow_end")
                        or datetime.fromtimestamp(r["end_time"]).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        datetime.fromtimestamp(r["last_seen"]).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        r["tags"],
                    )
                    for r in records
                ],
            )
    finally:
        disconnect_from_db(conn)


def delete_synthetic_flow(probe_id):
    conn = connect_to_db("newflows")
    if conn is None:
        raise sqlite3.OperationalError("Newflows database is not ready")
    try:
        with conn:
            conn.execute(
                "DELETE FROM synthetic_newflows WHERE probe_id = ?", (probe_id,)
            )
    finally:
        disconnect_from_db(conn)
