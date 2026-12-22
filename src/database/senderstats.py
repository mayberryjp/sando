import sqlite3
import time
from datetime import datetime

from src.const import CONST_SENDERSTATS_RETENTION_HOURS
from src.database.core import connect_to_db, disconnect_from_db


def _connect():
    conn = connect_to_db("senderstats")
    if conn is None:
        raise sqlite3.OperationalError("Sender statistics database is unavailable")
    return conn


def get_sender_stats_hour(timestamp: float) -> int:
    local_time = datetime.fromtimestamp(timestamp).astimezone()
    start = int(local_time.replace(minute=0, second=0, microsecond=0).timestamp())
    offset = local_time.utcoffset()
    if datetime.fromtimestamp(start).astimezone().utcoffset() == offset:
        return start

    # A partial-hour transition can skip :00 or repeat only part of the hour.
    # Find the first second of this occurrence with the arrival's UTC offset.
    end = int(timestamp)
    while end - start > 1:
        middle = (start + end) // 2
        if datetime.fromtimestamp(middle).astimezone().utcoffset() == offset:
            end = middle
        else:
            start = middle
    return end


def _expire(conn):
    current_hour = get_sender_stats_hour(time.time())
    cutoff = current_hour - (CONST_SENDERSTATS_RETENTION_HOURS - 1) * 3600
    conn.execute("DELETE FROM senderstats WHERE timestamp < ?", (cutoff,))
    return cutoff


def delete_aged_sender_stats():
    conn = _connect()
    try:
        with conn:
            _expire(conn)
    finally:
        disconnect_from_db(conn)


def update_sender_stats(stats, collector):
    """Persist batch totals keyed by (sender IP, arrival-hour Unix timestamp)."""
    conn = _connect()
    try:
        with conn:
            cutoff = _expire(conn)
            conn.executemany(
                """INSERT INTO senderstats (
                    sender_ip, collector, timestamp, packet_count, flow_count, error_count
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sender_ip, collector, timestamp) DO UPDATE SET
                    packet_count = packet_count + excluded.packet_count,
                    flow_count = flow_count + excluded.flow_count,
                    error_count = error_count + excluded.error_count""",
                (
                    (
                        sender_ip,
                        collector,
                        hour,
                        counts["packet_count"],
                        counts["flow_count"],
                        counts["error_count"],
                    )
                    for (sender_ip, hour), counts in stats.items()
                    if hour >= cutoff
                ),
            )
    finally:
        disconnect_from_db(conn)


def get_sender_stats(*, sender_ip=None, collector=None):
    clauses = []
    params = []
    for column, value in (("sender_ip", sender_ip), ("collector", collector)):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        with conn:
            _expire(conn)
            rows = conn.execute(
                "SELECT * FROM senderstats"
                + where
                + " ORDER BY timestamp DESC, sender_ip, collector",
                params,
            ).fetchall()
        stats = []
        for row in rows:
            item = dict(row)
            item["timestamp"] = (
                datetime.fromtimestamp(item["timestamp"])
                .astimezone()
                .isoformat(timespec="seconds")
            )
            stats.append(item)
        return {"stats": stats}
    finally:
        disconnect_from_db(conn)
