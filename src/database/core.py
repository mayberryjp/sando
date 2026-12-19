import logging
import os
import sqlite3
import time

from src.const import CONST_PERFORMANCE_DB, TABLE_DB_MAP
from src.utils.locallogging import log_error, log_info


def delete_database(db_path):
    """Deletes the specified SQLite database file if it exists."""
    logger = logging.getLogger(__name__)
    try:
        if os.path.exists(db_path):
            os.remove(db_path)
            log_info(logger, f"[INFO] Deleted: {db_path}")
        else:
            log_info(logger, f"[INFO] {db_path} does not exist, skipping deletion.")
    except Exception as e:
        log_error(logger, f"[ERROR] Error deleting {db_path}: {e}")


def connect_to_db(table):
    """
    Connect to the appropriate database based on the table name.
    Args:
        table_name (str): The name of the table to determine which database to connect to.
    Returns:
        sqlite3.Connection: The database connection object.
    """
    logger = logging.getLogger(__name__)
    DB_NAME = TABLE_DB_MAP.get(table)
    if not DB_NAME:
        raise ValueError(f"No database mapping found for table: {table}")

    if not os.path.exists(DB_NAME):
        log_error(
            logger, f"[ERROR] Database file does not exist: {DB_NAME} (table: {table})"
        )
        return None

    try:
        # timeout= sets busy_timeout (seconds)
        conn = sqlite3.connect(DB_NAME, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        # log_info(logger, f"[INFO] Connected to database: {DB_NAME} table {table}")
        return conn
    except sqlite3.Error as e:
        log_error(
            logger, f"[ERROR] Error connecting to database {DB_NAME} table {table}: {e}"
        )
        return None


def disconnect_from_db(conn):
    """
    Safely close the database connection.

    Args:
        conn: The SQLite connection object to close.
    """
    logger = logging.getLogger(__name__)
    try:
        if conn:
            conn.close()
            # log_info(logger, "[INFO] Database connection closed successfully.")
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error closing database connection: {e}")
    except Exception as e:
        log_error(
            logger, f"[ERROR] Unexpected error while closing database connection: {e}"
        )


def create_table(create_table_sql, table):
    """Initializes a SQLite database with the specified schema."""
    logger = logging.getLogger(__name__)

    db_name = TABLE_DB_MAP.get(table)
    if not db_name:
        raise ValueError(f"No database mapping found for table: {table}")

    conn = None
    try:
        conn = sqlite3.connect(db_name)
        conn.execute("PRAGMA busy_timeout = 10000")
        cursor = conn.cursor()
        cursor.executescript(create_table_sql)
        cursor.execute("PRAGMA journal_mode=WAL;")
        log_info(logger, f"[INFO] {db_name} table {table} initialized successfully.")
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error initializing {db_name}: {e}")
    finally:
        if conn:
            disconnect_from_db(conn)


def delete_all_records(table_name):
    """Delete all records from the specified database and table."""
    logger = logging.getLogger(__name__)
    db_name = TABLE_DB_MAP.get(table_name)
    if not db_name:
        raise ValueError(f"No database mapping found for table: {table_name}")

    conn = connect_to_db(table_name)
    if conn:
        try:
            cursor = conn.cursor()
            cursor.execute(f"DELETE FROM {table_name}")
            conn.commit()
            log_info(logger, f"[INFO] All records deleted from {db_name} {table_name}")
        except sqlite3.Error as e:
            log_error(
                logger,
                f"[ERROR] Error deleting records from {db_name} {table_name}: {e}",
            )
        finally:
            disconnect_from_db(conn)


def replace_all_records(table_name, insert_sql, rows):
    """Replace a validated reference snapshot atomically, rolling back on failure."""
    logger = logging.getLogger(__name__)
    conn = connect_to_db(table_name)
    if not conn:
        log_error(logger, f"[ERROR] Unable to connect for {table_name} refresh")
        return False

    try:
        with conn:
            conn.execute(f"DELETE FROM {table_name}")
            conn.executemany(insert_sql, rows)
        return True
    except (sqlite3.Error, ValueError, TypeError, OverflowError) as exc:
        log_error(logger, f"[ERROR] Failed to replace {table_name} snapshot: {exc}")
        return False
    finally:
        disconnect_from_db(conn)


def get_row_count(table_name):
    """
    Get the total number of rows in a specified database table.

    Args:
        db_name (str): The database file path
        table_name (str): The table name to count rows from

    Returns:
        int: Number of rows in the table, or -1 if there's an error
    """
    logger = logging.getLogger(__name__)
    db_name = TABLE_DB_MAP.get(table_name)
    if not db_name:
        raise ValueError(f"No database mapping found for table: {table_name}")

    try:
        conn = connect_to_db(table_name)
        if not conn:
            log_error(logger, f"[ERROR] Unable to connect to database {db_name}")
            return -1

        cursor = conn.cursor()
        cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
        count = cursor.fetchone()[0]

        return count

    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error counting rows in {db_name}.{table_name}: {e}")
        return -1
    finally:
        if "conn" in locals():
            disconnect_from_db(conn)


def insert_dbperformance(table_name, query, description, execution_time, rows_returned):
    """
    Insert a performance record into the dbperformance table.

    Args:
        db_name (str): The database file path.
        query (str): The SQL query string.
        execution_time (float): Execution time in milliseconds.
        rows_returned (int): Number of rows returned or affected.
        run_timestamp (str, optional): Timestamp of the run. If None, uses current time.
    """
    logger = logging.getLogger(__name__)

    try:
        conn = connect_to_db("dbperformance")
        if not conn:
            log_error(
                logger,
                f"[ERROR] Unable to connect to {CONST_PERFORMANCE_DB} for dbperformance insert.",
            )
            return False
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO dbperformance (db_name, query, function, execution_time, rows_returned, run_timestamp)
            VALUES (?, ?, ?, ?, ?, datetime('now', 'localtime'))
        """,
            (table_name, query, description, execution_time, rows_returned),
        )
        conn.commit()
        # log_info(logger, f"[INFO] Inserted dbperformance record for query: {query[:50]}...")
        return True
    except Exception as e:
        log_error(logger, f"[ERROR] Failed to insert dbperformance record: {e}")
        return False
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def run_timed_query(cursor, query, params=None, description=None, fetch_all=True):
    """
    Execute a database query and time its execution.

    Args:
        cursor: The database cursor
        query: The SQL query string
        params: Parameters for the query (optional)
        description: Description of the query (optional)
        fetch_all: Whether to fetch all results (default True)

    Returns:
        tuple: (results, execution_time_ms) or (rowcount, execution_time_ms) for non-SELECT queries
    """
    logger = logging.getLogger(__name__)
    desc = (
        description or query.split()[0:3]
    )  # Use first few words of query if no description

    start_time = time.time()
    if params:
        cursor.execute(query, params)
    else:
        cursor.execute(query)

    if fetch_all:
        results = cursor.fetchall()
        execution_time = time.time() - start_time
        log_info(
            logger,
            f"[PERFORMANCE] Query '{desc}' returned {len(results)} rows in {execution_time:.2f} ms",
        )
        insert_dbperformance("", query, desc, execution_time, len(results))
        return results, execution_time
    else:
        rowcount = cursor.rowcount
        execution_time = time.time() - start_time
        log_info(
            logger,
            f"[PERFORMANCE] Query '{desc}' affected {rowcount} rows in {execution_time:.2f} ms",
        )
        insert_dbperformance("", query, desc, execution_time, rowcount)
        return rowcount, execution_time


def delete_aged_dbperformance(days=30):
    """
    Delete dbperformance entries older than the specified number of days.

    Args:
        days (int): Age threshold in days. Records older than this will be deleted. Defaults to 30.

    Returns:
        int: Number of rows deleted, or -1 on error.
    """
    logger = logging.getLogger(__name__)

    try:
        conn = connect_to_db("dbperformance")
        if not conn:
            log_error(
                logger,
                f"[ERROR] Unable to connect to {CONST_PERFORMANCE_DB} for aged entry deletion.",
            )
            return -1

        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM dbperformance WHERE run_timestamp < datetime('now', 'localtime', ?)",
            (f"-{days} days",),
        )
        deleted = cursor.rowcount
        conn.commit()
        # VACUUM reclaims freed pages back to the OS; it must run outside a transaction.
        cursor.execute("VACUUM")
        log_info(
            logger,
            f"[INFO] Deleted {deleted} aged dbperformance entries older than {days} days.",
        )
        return deleted
    except sqlite3.Error as e:
        log_error(logger, f"[ERROR] Error deleting aged dbperformance entries: {e}")
        return -1
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)


def delete_table(table_name):
    """
    Delete (drop) a table from the specified SQLite database.

    Args:
        db_name (str): The database file path.
        table_name (str): The name of the table to drop.

    Returns:
        bool: True if the table was deleted successfully, False otherwise.
    """
    logger = logging.getLogger(__name__)
    db_name = TABLE_DB_MAP.get(table_name)
    if not db_name:
        raise ValueError(f"No database mapping found for table: {table_name}")

    try:
        conn = connect_to_db(table_name)
        if not conn:
            log_error(logger, f"[ERROR] Unable to connect to database {db_name}")
            return False

        cursor = conn.cursor()
        cursor.execute(f"DROP TABLE IF EXISTS {table_name}")
        conn.commit()
        log_info(logger, f"[INFO] Table '{table_name}' deleted from {db_name}")
        return True
    except sqlite3.Error as e:
        log_error(
            logger, f"[ERROR] Error deleting table {table_name} from {db_name}: {e}"
        )
        return False
    finally:
        if "conn" in locals() and conn:
            disconnect_from_db(conn)
