import bisect
import ipaddress
import logging
import time
import uuid
from contextlib import closing

from src.const import CONST_CREATE_EXPLORE_SQL, CONST_EXPLORE_DB
from src.database.core import (
    connect_to_db,
    delete_all_records,
    disconnect_from_db,
)
from src.database.dnsqueries import get_ip_to_domain_mapping
from src.utils.locallogging import log_error, log_info
from src.utils.network import decode_ip_number, ip_to_int


def bulk_populate_master_flow_view():
    """
    Aggregate flows before enrichment and atomically replace the Explore snapshot.
    """
    logger = logging.getLogger(__name__)
    started = time.monotonic()
    staging_table = f"explore_staging_{uuid.uuid4().hex}"
    staging_created = False

    def open_db(table):
        conn = connect_to_db(table)
        if conn is None:
            raise ConnectionError(f"Unable to connect to {table} database")
        return conn

    try:
        log_info(logger, "[INFO] Loading dnskeyvalue...")
        with closing(open_db("dnskeyvalue")) as conn:
            dnskeyvalue = dict(conn.execute("SELECT ip, domain FROM dnskeyvalue"))

        log_info(logger, "[INFO] Loading geolocation...")
        geolocations = {4: [], 6: []}
        with closing(open_db("geolocation")) as conn:
            for network, start_ip, end_ip, country in conn.execute(
                "SELECT network, start_ip, end_ip, country_name FROM geolocation"
            ):
                geolocations[
                    ipaddress.ip_network(network, strict=False).version
                ].append(
                    (decode_ip_number(start_ip), decode_ip_number(end_ip), country)
                )
        for ranges in geolocations.values():
            ranges.sort(key=lambda x: x[0])
        geo_starts = {
            version: [start for start, end, country in ranges]
            for version, ranges in geolocations.items()
        }

        log_info(logger, "[INFO] Loading ipasn...")
        ipasns = {4: [], 6: []}
        with closing(open_db("ipasn")) as conn:
            for network, start_ip, end_ip, asn, isp in conn.execute(
                "SELECT network, start_ip, end_ip, asn, isp_name FROM ipasn"
            ):
                ipasns[ipaddress.ip_network(network, strict=False).version].append(
                    (decode_ip_number(start_ip), decode_ip_number(end_ip), asn, isp)
                )
        for ranges in ipasns.values():
            ranges.sort(key=lambda x: x[0])
        ipasn_starts = {
            version: [start for start, end, asn, isp in ranges]
            for version, ranges in ipasns.items()
        }

        def lookup_geo(ip):
            address = ipaddress.ip_address(ip)
            ip_int = int(address)
            idx = bisect.bisect_right(geo_starts[address.version], ip_int) - 1
            if idx >= 0:
                start, end, country = geolocations[address.version][idx]
                if start <= ip_int <= end:
                    return country
            return None

        def lookup_ipasn(ip):
            address = ipaddress.ip_address(ip)
            ip_int = int(address)
            idx = bisect.bisect_right(ipasn_starts[address.version], ip_int) - 1
            if idx >= 0:
                start, end, asn, isp = ipasns[address.version][idx]
                if start <= ip_int <= end:
                    return asn, isp
            return None, None

        with closing(open_db("localhosts")) as conn:
            localhosts = {
                ip: {"description": desc or "", "dns": dns or ""}
                for ip, desc, dns in conn.execute(
                    "SELECT ip_address, local_description, dns_hostname FROM localhosts"
                )
            }

        schema = [
            statement.strip()
            for statement in CONST_CREATE_EXPLORE_SQL.split(";")
            if statement.strip()
        ]
        staging_schema = schema[0].replace("explore (", f"{staging_table} (", 1)
        with closing(open_db("explore")) as target:
            target.execute(staging_schema)
            target.commit()
            staging_created = True
            insert_sql = f"""
                INSERT INTO {staging_table} (
                    src_ip, dst_ip, src_ip_int, dst_ip_int, dst_port, protocol, tags,
                    max_last_seen, sum_packets, sum_bytes, sum_times_seen, row_count,
                    src_dns, dst_dns, src_country, dst_country,
                    src_asn, dst_asn, src_isp, dst_isp,
                    src_sandoname, dst_sandoname, concat
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
            log_info(logger, "[INFO] Aggregating allflows for Explore...")
            with closing(open_db("allflows")) as source:
                # The first timestamp matters when a group contains only NULL/empty values.
                rows = source.execute(
                    """
                    WITH grouped AS (
                        SELECT src_ip, dst_ip, dst_port, protocol, tags,
                               SUM(packets) AS packets, SUM(bytes) AS bytes,
                               SUM(times_seen) AS times_seen, COUNT(*) AS row_count,
                               COUNT(packets) AS packet_count, COUNT(bytes) AS byte_count,
                               COUNT(times_seen) AS seen_count,
                               MAX(NULLIF(last_seen, '')) AS max_seen,
                               MIN(rowid) AS first_id,
                               (src_port IS NULL OR dst_port IS NULL) AS invalid_port
                        FROM allflows
                        WHERE src_port > dst_port OR src_port IS NULL OR dst_port IS NULL
                        GROUP BY src_ip, dst_ip, dst_port, protocol, tags, invalid_port
                    )
                    SELECT g.src_ip, g.dst_ip, g.dst_port, g.protocol, g.tags,
                           g.packets, g.bytes, g.times_seen, g.row_count,
                           COALESCE(g.max_seen, first.last_seen),
                           g.packet_count, g.byte_count, g.seen_count, g.invalid_port
                    FROM grouped AS g
                    JOIN allflows AS first ON first.rowid = g.first_id
                    """
                )
                batch = []
                total = 0
                flow_count = 0
                for row in rows:
                    (
                        src_ip,
                        dst_ip,
                        dst_port,
                        protocol,
                        tags,
                        sum_packets,
                        sum_bytes,
                        sum_times_seen,
                        row_count,
                        max_last_seen,
                        packet_count,
                        byte_count,
                        seen_count,
                        invalid_port,
                    ) = row
                    if invalid_port:
                        raise ValueError("Flow has a NULL source or destination port")
                    if (
                        row_count > 1
                        and min(packet_count, byte_count, seen_count) < row_count
                    ):
                        raise ValueError("Cannot aggregate flows with NULL counters")

                    src_ip_int = ip_to_int(src_ip, ip_version=4)
                    dst_ip_int = ip_to_int(dst_ip, ip_version=4)
                    src_dns = dnskeyvalue.get(src_ip) or localhosts.get(src_ip, {}).get(
                        "dns", ""
                    )
                    dst_dns = dnskeyvalue.get(dst_ip) or localhosts.get(dst_ip, {}).get(
                        "dns", ""
                    )
                    src_country = (
                        lookup_geo(src_ip) if ip_to_int(src_ip) is not None else None
                    )
                    dst_country = (
                        lookup_geo(dst_ip) if ip_to_int(dst_ip) is not None else None
                    )
                    src_asn, src_isp = (
                        lookup_ipasn(src_ip)
                        if ip_to_int(src_ip) is not None
                        else (None, None)
                    )
                    dst_asn, dst_isp = (
                        lookup_ipasn(dst_ip)
                        if ip_to_int(dst_ip) is not None
                        else (None, None)
                    )
                    src_sandoname = localhosts.get(src_ip, {}).get("description", "")
                    dst_sandoname = localhosts.get(dst_ip, {}).get("description", "")
                    group_key = (
                        src_ip,
                        dst_ip,
                        src_ip_int,
                        dst_ip_int,
                        dst_port,
                        protocol,
                        tags,
                        src_dns,
                        dst_dns,
                        src_country,
                        dst_country,
                        src_asn,
                        dst_asn,
                        src_isp,
                        dst_isp,
                        src_sandoname,
                        dst_sandoname,
                    )
                    concat = "_".join(
                        str(value)
                        for value in (
                            *group_key,
                            sum_packets,
                            sum_bytes,
                            sum_times_seen,
                            max_last_seen,
                        )
                    )
                    batch.append(
                        (
                            src_ip,
                            dst_ip,
                            src_ip_int,
                            dst_ip_int,
                            dst_port,
                            protocol,
                            tags,
                            max_last_seen,
                            sum_packets,
                            sum_bytes,
                            sum_times_seen,
                            row_count,
                            src_dns,
                            dst_dns,
                            src_country,
                            dst_country,
                            src_asn,
                            dst_asn,
                            src_isp,
                            dst_isp,
                            src_sandoname,
                            dst_sandoname,
                            concat,
                        )
                    )
                    total += 1
                    flow_count += row_count
                    if len(batch) == 1000:
                        target.executemany(insert_sql, batch)
                        target.commit()
                        batch.clear()
                if batch:
                    target.executemany(insert_sql, batch)
                    target.commit()

            log_info(
                logger,
                f"[INFO] Aggregated {flow_count} eligible flows into {total} summary rows.",
            )
            # Keep the old snapshot visible until the replacement and its indexes are ready.
            with target:
                target.execute("BEGIN")
                target.execute("DROP TABLE IF EXISTS explore")
                target.execute(f"ALTER TABLE {staging_table} RENAME TO explore")
                for statement in schema[1:]:
                    target.execute(statement)
            staging_created = False
        elapsed = time.monotonic() - started
        log_info(
            logger,
            f"[INFO] Inserted {total} summary records into explore in {CONST_EXPLORE_DB} "
            f"in {elapsed:.2f} seconds.",
        )
        return True
    except Exception as e:
        log_error(logger, f"[ERROR] Failed to bulk populate master_flow_view: {e}")
        return False
    finally:
        if staging_created:
            try:
                with closing(open_db("explore")) as conn, conn:
                    conn.execute(f"DROP TABLE IF EXISTS {staging_table}")
            except Exception as e:
                log_error(
                    logger, f"[ERROR] Failed to remove Explore staging table: {e}"
                )


def create_dns_key_value():
    """
    Runs get_ip_to_domain_mapping from src.database.dnsqueries and writes the results to exploreflow.db as dnskeyvalue table.
    """

    logger = logging.getLogger(__name__)
    try:
        log_info(logger, "[INFO] Running get_ip_to_domain_mapping...")
        mapping = get_ip_to_domain_mapping()
        if not mapping:
            log_info(logger, "[INFO] No DNS key-value data to write.")
            return

        log_info(logger, f"[INFO] Connecting to target database: {CONST_EXPLORE_DB}")
        delete_all_records("dnskeyvalue")
        conn = connect_to_db("dnskeyvalue")
        cursor = conn.cursor()
        # Prepare data for insertion
        rows = [(ip, domain) for ip, domain in mapping.items()]
        cursor.executemany(
            "INSERT OR REPLACE INTO dnskeyvalue (ip, domain) VALUES (?, ?)", rows
        )
        conn.commit()
        log_info(
            logger,
            f"[INFO] Inserted {len(rows)} DNS key-value records into dnskeyvalue in {CONST_EXPLORE_DB}.",
        )
    except Exception as e:
        log_error(logger, f"[ERROR] Failed to create dnskeyvalue table: {e}")
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def get_latest_master_flows(limit=100, page=0):
    """
    Get `limit` rows from explore in CONST_EXPLORE_DB,
    sorted by packets descending, with pagination support.
    Returns a dict with 'total', 'page', 'limit', and 'results'.
    """
    try:
        offset = page * limit
        conn = connect_to_db("explore")
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM explore")
        total = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT
                src_ip, dst_ip, src_ip_int, dst_ip_int, dst_port, protocol, tags,
                src_dns, dst_dns, src_country, dst_country,
                src_asn, dst_asn, src_isp, dst_isp,
                src_sandoname, dst_sandoname,
                sum_packets, sum_bytes, sum_times_seen, max_last_seen, row_count
            FROM explore
            ORDER BY sum_packets DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        results = [dict(zip(columns, row)) for row in rows]

        return {
            "total": total,
            "page": page,
            "limit": limit,
            "results": results,
            "success": True,
        }
    except Exception as e:
        log_error(
            logging.getLogger(__name__),
            f"[ERROR] Failed to get latest master flows: {e}",
        )
        return {
            "total": 0,
            "page": page,
            "limit": limit,
            "results": [],
            "success": False,
            "error": str(e),
        }
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def search_master_flows_by_concat(search_string, page=0, page_size=100):
    """
    Search the explore table for rows where the concat column matches the search_string (wildcard, case-insensitive).
    Supports pagination via page and page_size.
    Returns a dict with 'total', 'page', 'page_size', and 'results'.
    """
    try:
        offset = page * page_size
        conn = connect_to_db("explore")
        cursor = conn.cursor()

        like_pattern = f"%{search_string}%"

        cursor.execute(
            "SELECT COUNT(*) FROM explore WHERE concat LIKE ? COLLATE NOCASE",
            (like_pattern,),
        )
        total = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT
                src_ip, dst_ip, src_ip_int, dst_ip_int, dst_port, protocol, tags,
                src_dns, dst_dns, src_country, dst_country,
                src_asn, dst_asn, src_isp, dst_isp,
                src_sandoname, dst_sandoname,
                sum_packets, sum_bytes, sum_times_seen, max_last_seen, row_count
            FROM explore
            WHERE concat LIKE ? COLLATE NOCASE
            ORDER BY sum_packets DESC
            LIMIT ? OFFSET ?
            """,
            (like_pattern, page_size, offset),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        results = [dict(zip(columns, row)) for row in rows]

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "results": results,
            "success": True,
        }
    except Exception as e:
        log_error(
            logging.getLogger(__name__),
            f"[ERROR] Failed to search master flows by concat: {e}",
        )
        return {
            "total": 0,
            "page": page,
            "page_size": page_size,
            "results": [],
            "success": False,
            "error": str(e),
        }
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


_FLOW_COLUMNS = """
    src_ip, dst_ip, dst_port, protocol, sum_packets, sum_bytes,
    sum_times_seen, max_last_seen, tags,
    src_dns, dst_dns, src_country, dst_country, src_asn, dst_asn,
    src_isp, dst_isp, src_sandoname, dst_sandoname
"""


def get_top_flows(limit=25, order_by="bytes"):
    """Return top flows across all hosts ordered by bytes or packets."""
    order_col = "sum_bytes" if order_by != "packets" else "sum_packets"
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore ORDER BY {order_col} DESC LIMIT ?",
            (limit,),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(logging.getLogger(__name__), f"[ERROR] get_top_flows failed: {e}")
        return []


def get_flows_for_ip(ip_address, limit=25, order_by="bytes"):
    """Return flows where src_ip or dst_ip matches, ordered by bytes or packets."""
    order_col = "sum_bytes" if order_by != "packets" else "sum_packets"
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore WHERE src_ip = ? OR dst_ip = ? ORDER BY {order_col} DESC LIMIT ?",
            (ip_address, ip_address, limit),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(logging.getLogger(__name__), f"[ERROR] get_flows_for_ip failed: {e}")
        return []


def get_flows_for_country(country, limit=50):
    """Return flows where src or dst country matches (partial, case-insensitive)."""
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore WHERE src_country LIKE ? OR dst_country LIKE ? ORDER BY sum_bytes DESC LIMIT ?",
            (f"%{country}%", f"%{country}%", limit),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(
            logging.getLogger(__name__), f"[ERROR] get_flows_for_country failed: {e}"
        )
        return []


def get_flows_for_port(port, limit=50):
    """Return flows on a specific destination port."""
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore WHERE dst_port = ? ORDER BY sum_bytes DESC LIMIT ?",
            (port, limit),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(
            logging.getLogger(__name__), f"[ERROR] get_flows_for_port failed: {e}"
        )
        return []


def get_flows_for_tag(tag, limit=50):
    """Return flows whose tags column contains the given tag string."""
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore WHERE tags LIKE ? ORDER BY sum_bytes DESC LIMIT ?",
            (f"%{tag}%", limit),
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(logging.getLogger(__name__), f"[ERROR] get_flows_for_tag failed: {e}")
        return []


def search_flows(
    src_ip=None, dst_ip=None, dst_port=None, country=None, tag=None, limit=50
):
    """Flexible flow search; all filters are optional and combined with AND logic."""
    clauses = []
    params = []
    if src_ip:
        clauses.append("src_ip = ?")
        params.append(src_ip)
    if dst_ip:
        clauses.append("dst_ip = ?")
        params.append(dst_ip)
    if dst_port is not None:
        clauses.append("dst_port = ?")
        params.append(dst_port)
    if country:
        clauses.append("(src_country LIKE ? OR dst_country LIKE ?)")
        params.extend([f"%{country}%", f"%{country}%"])
    if tag:
        clauses.append("tags LIKE ?")
        params.append(f"%{tag}%")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    try:
        conn = connect_to_db("explore")
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {_FLOW_COLUMNS} FROM explore {where} ORDER BY sum_bytes DESC LIMIT ?",
            params,
        )
        rows = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        disconnect_from_db(conn)
        return [dict(zip(columns, row)) for row in rows]
    except Exception as e:
        log_error(logging.getLogger(__name__), f"[ERROR] search_flows failed: {e}")
        return []
