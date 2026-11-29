import os
import sqlite3
import time
from datetime import datetime

from src.const import CONST_SYNTHETICS_RETENTION_HOURS, TABLE_DB_MAP
from src.database.core import connect_to_db, disconnect_from_db

PROTOCOLS = ("netflow", "ipfix")


def _connect():
    conn = connect_to_db("synthetics")
    if conn is None:
        raise sqlite3.OperationalError("Synthetics database is not ready")
    return conn


def _local_hour(timestamp):
    return int(
        datetime.fromtimestamp(timestamp)
        .replace(minute=0, second=0, microsecond=0)
        .timestamp()
    )


def _expire(conn, now):
    hours = [_local_hour(now)]
    for _ in range(CONST_SYNTHETICS_RETENTION_HOURS - 1):
        hours.append(_local_hour(hours[-1] - 1))
    cutoff = hours[-1]
    conn.execute("DELETE FROM synthetics WHERE hour < ?", (cutoff,))
    conn.execute("DELETE FROM synthetic_probes WHERE sent_hour < ?", (cutoff,))
    conn.executemany(
        "INSERT OR IGNORE INTO synthetics(protocol, hour) VALUES (?, ?)",
        [(protocol, hour) for protocol in PROTOCOLS for hour in hours],
    )
    return cutoff


def delete_aged_synthetics(now=None):
    now = time.time() if now is None else now
    conn = _connect()
    try:
        with conn:
            cutoff = _expire(conn, now)
    finally:
        disconnect_from_db(conn)
    conn = connect_to_db("newflows")
    if conn is None:
        raise sqlite3.OperationalError("Newflows database is not ready")
    try:
        with conn:
            conn.execute(
                "DELETE FROM synthetic_newflows WHERE sent_hour < ?", (cutoff,)
            )
    finally:
        disconnect_from_db(conn)


def send_registered_probe(sock, target, collector, probe_id, record, packet):
    """Persist identity before the wire send; count only successful UDP sends."""
    if collector not in PROTOCOLS:
        raise ValueError("Unknown synthetic collector")
    exporter_ip, exporter_port = sock.getsockname()[:2]
    conn = _connect()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            _expire(conn, time.time())
            sent_ns = time.time_ns()
            hour = _local_hour(sent_ns / 1_000_000_000)
            conn.execute(
                """INSERT INTO synthetic_probes
                (probe_id, collector, exporter_ip, exporter_port, src_ip, dst_ip,
                 src_port, dst_port, protocol, sent_ns, sent_hour)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    probe_id,
                    collector,
                    exporter_ip,
                    exporter_port,
                    record["src_ip"],
                    record["dst_ip"],
                    record["src_port"],
                    record["dst_port"],
                    record["protocol"],
                    sent_ns,
                    hour,
                ),
            )
        sent_ns = time.time_ns()
        if sock.sendto(packet, target) != len(packet):
            raise OSError("Incomplete synthetic UDP send")
        hour = _local_hour(sent_ns / 1_000_000_000)
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            _expire(conn, sent_ns / 1_000_000_000)
            conn.execute(
                """UPDATE synthetic_probes SET sent_ns = ?, sent_hour = ?,
                sent_confirmed = 1 WHERE probe_id = ?""",
                (sent_ns, hour, probe_id),
            )
            conn.execute(
                "UPDATE synthetics SET sent = sent + 1 WHERE protocol = ? AND hour = ?",
                (collector, hour),
            )
            _account_completion(conn, probe_id)
    finally:
        disconnect_from_db(conn)


def identify_probe(collector, exporter, record):
    return identify_probes(collector, exporter, [record])[0]


def identify_probes(collector, exporter, records):
    # An absent DB on an old installation must not interrupt real collection.
    if not records or not os.path.exists(TABLE_DB_MAP["synthetics"]):
        return [None] * len(records)
    conn = _connect()
    try:
        rows = conn.execute(
            """SELECT src_ip, dst_ip, src_port, dst_port, protocol,
                      probe_id, sent_hour, completed FROM synthetic_probes
            WHERE collector = ? AND exporter_ip = ? AND exporter_port = ?""",
            (collector, exporter[0], exporter[1]),
        ).fetchall()
        registered = {row[:5]: row[5:] for row in rows}
        keys = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")
        return [
            registered.get(tuple(record[key] for key in keys)) for record in records
        ]
    finally:
        disconnect_from_db(conn)


def complete_probe(probe_id, completed_ns=None):
    completed_ns = time.time_ns() if completed_ns is None else completed_ns
    conn = _connect()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            cutoff = _expire(conn, completed_ns / 1_000_000_000)
            row = conn.execute(
                "SELECT sent_hour, completed_ns FROM synthetic_probes WHERE probe_id = ?",
                (probe_id,),
            ).fetchone()
            if row is None or row[1] is not None or row[0] < cutoff:
                return False
            conn.execute(
                "UPDATE synthetic_probes SET completed_ns = ? WHERE probe_id = ?",
                (completed_ns, probe_id),
            )
            _account_completion(conn, probe_id)
            return True
    finally:
        disconnect_from_db(conn)


def _account_completion(conn, probe_id):
    row = conn.execute(
        """SELECT collector, sent_hour, sent_ns, completed_ns FROM synthetic_probes
        WHERE probe_id = ? AND sent_confirmed = 1 AND completed = 0
          AND completed_ns IS NOT NULL""",
        (probe_id,),
    ).fetchone()
    if row is None:
        return
    latency = max(0, row[3] - row[2]) / 1_000_000
    conn.execute(
        "UPDATE synthetic_probes SET completed = 1 WHERE probe_id = ?", (probe_id,)
    )
    conn.execute(
        """UPDATE synthetics SET processed = processed + 1,
        latency_sum_ms = latency_sum_ms + ?,
        latency_min_ms = CASE WHEN latency_min_ms IS NULL THEN ? ELSE MIN(latency_min_ms, ?) END,
        latency_max_ms = CASE WHEN latency_max_ms IS NULL THEN ? ELSE MAX(latency_max_ms, ?) END
        WHERE protocol = ? AND hour = ?""",
        (latency, latency, latency, latency, latency, row[0], row[1]),
    )


def get_synthetic_stats():
    delete_aged_synthetics()
    conn = _connect()
    try:
        rows = conn.execute(
            """SELECT protocol, hour, sent, processed, sent - processed AS loss, loss_pct,
            latency_min_ms, latency_sum_ms / NULLIF(processed, 0), latency_max_ms
            FROM synthetics ORDER BY protocol, hour DESC"""
        ).fetchall()
        keys = (
            "protocol",
            "hour",
            "sent",
            "processed",
            "loss",
            "loss_pct",
            "min_latency_ms",
            "avg_latency_ms",
            "max_latency_ms",
        )
        stats = []
        for row in rows:
            item = dict(zip(keys, row))
            item["hour"] = datetime.fromtimestamp(item["hour"]).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            stats.append(item)
        return {"stats": stats}
    finally:
        disconnect_from_db(conn)
