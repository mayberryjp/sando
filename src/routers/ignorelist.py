import json
import logging
import sqlite3

from bottle import Bottle, request, response

from src.database.ignorelist import (
    delete_ignorelist_entry,
    delete_stale_ignorelist_entries,
    get_ignorelist_for_ip,
    get_ignorelist_snapshot,
    get_stale_ignorelist_entries,
    insert_ignorelist_entry,
)
from src.utils.locallogging import log_error, log_info

app = Bottle()


def setup_ignorelist_routes(app):

    @app.route("/api/ignorelist", method=["GET", "POST"])
    def ignorelist():
        """
        API endpoint to get all ignorelist entries or add a new entry.

        Returns:
            JSON array containing all ignorelist entries for GET requests or
            a success/error message for POST requests.
        """
        logger = logging.getLogger(__name__)

        if request.method == "GET":
            try:
                etag, ignorelist_entries = get_ignorelist_snapshot(
                    request.headers.get("If-None-Match")
                )
                if ignorelist_entries is None:
                    response.set_header("ETag", etag)
                    response.status = 304
                    return ""

                # Format the response to match the expected structure
                formatted_entries = []
                for entry in ignorelist_entries:
                    formatted_entry = {
                        "ignorelist_id": entry[0],
                        "src_ip": entry[1],
                        "dst_ip": entry[2],
                        "dst_port": entry[3],
                        "protocol": entry[4],
                        "added": entry[5],
                    }
                    formatted_entries.append(formatted_entry)

                body = json.dumps(formatted_entries)
                response.content_type = "application/json"
                response.set_header("ETag", etag)
                log_info(
                    logger,
                    f"[INFO] Fetched {len(formatted_entries)} ignorelist entries successfully",
                )
                return body

            except Exception as e:
                log_error(logger, f"[ERROR] Failed to fetch ignorelist entries: {e}")
                response.status = 500
                return {"error": str(e)}

        elif request.method == "POST":
            # Add a new ignorelist entry
            data = request.json
            if not isinstance(data, dict):
                message = "Request body must be a JSON object"
                log_error(logger, f"[ERROR] {message}")
                response.status = 400
                return {"error": message}

            ignorelist_id = data.get("ignorelist_id")
            src_ip = data.get("src_ip")
            dst_ip = data.get("dst_ip")
            src_port = data.get("src_port")
            dst_port = data.get("dst_port")
            protocol = data.get("protocol")

            log_info(logger, f"[DEBUG] {src_port}")

            if (
                not ignorelist_id
                or not src_ip
                or not dst_ip
                or dst_port is None
                or dst_port == ""
                or protocol is None
                or protocol == ""
            ):
                message = "Required fields missing (ignorelist_id, src_ip, dst_ip, dst_port, protocol)"
                log_error(logger, f"[ERROR] {message}")
                response.status = 400
                return {"error": message}

            if dst_port != "*":
                try:
                    if isinstance(dst_port, bool) or not isinstance(
                        dst_port, (int, str)
                    ):
                        raise ValueError
                    if isinstance(dst_port, str) and (
                        not dst_port.isascii() or not dst_port.isdecimal()
                    ):
                        raise ValueError
                    dst_port = int(dst_port)
                    if not 0 <= dst_port <= 65535:
                        raise ValueError
                except ValueError:
                    message = "dst_port must be an integer between 0 and 65535 or '*'"
                    log_error(logger, f"[ERROR] {message}")
                    response.status = 400
                    return {"error": message}

            try:

                inserted = insert_ignorelist_entry(
                    ignorelist_id, src_ip, dst_ip, dst_port, protocol, src_port=src_port
                )
                if inserted is not True:
                    response.status = 500
                    return {
                        "error": (
                            "IgnoreList operation did not complete; "
                            "the rule may have been saved but not fully applied"
                        )
                    }

                response.content_type = "application/json"
                log_info(
                    logger,
                    f"[INFO] Added new ignorelist entry: {ignorelist_id} {src_ip} -> {dst_ip}:{dst_port}/{protocol}",
                )
                return {"message": "IgnoreList entry added successfully"}

            except Exception as e:
                log_error(logger, f"[ERROR] Error adding ignorelist entry: {e}")
                response.status = 500
                return {"error": str(e)}

    @app.get("/api/ignorelist/stale")
    def get_stale_ignorelist():
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        try:
            return json.dumps(get_stale_ignorelist_entries())
        except sqlite3.Error as error:
            log_error(
                logger, f"[ERROR] Failed to fetch stale ignorelist entries: {error}"
            )
            response.status = 500
            return {"error": "Failed to fetch stale ignorelist entries"}

    @app.route("/api/ignorelist/stale", method=["DELETE"])
    def delete_stale_ignorelist():
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        try:
            deleted_count = delete_stale_ignorelist_entries()
            return {
                "message": "Stale ignorelist entries deleted successfully",
                "deleted_count": deleted_count,
            }
        except Exception as error:
            log_error(
                logger, f"[ERROR] Failed to delete stale ignorelist entries: {error}"
            )
            response.status = 500
            return {"error": "Failed to delete stale ignorelist entries"}

    @app.route("/api/ignorelist/<id>", method=["DELETE"])
    def modify_ignorelist(id):
        logger = logging.getLogger(__name__)

        if request.method == "DELETE":
            # Delete a ignorelist entry
            try:
                deleted = delete_ignorelist_entry(id)
                if deleted is None:
                    response.status = 500
                    return {"error": "Failed to delete IgnoreList entry"}
                if not deleted:
                    response.status = 404
                    return {"error": f"No IgnoreList entry found with ID {id}"}
                response.content_type = "application/json"
                log_info(logger, f"Deleted ignorelist entry: {id}")
                return {"message": "IgnoreList entry deleted successfully"}
            except Exception as e:
                log_error(logger, f"Error deleting ignorelist entry: {e}")
                response.status = 500
                return {"error": str(e)}

    @app.route("/api/ignorelist/ip/<ip_address>", method=["GET"])
    def get_ignorelist_by_ip(ip_address):
        """
        API endpoint to get all ignorelist entries for a specific IP address.

        Args:
            ip_address (str): The IP address to filter ignorelist entries by

        Returns:
            JSON array containing all ignorelist entries for the specified IP address
        """
        logger = logging.getLogger(__name__)

        try:
            # Use the function to get ignorelist entries for the IP
            ignorelist_entries = get_ignorelist_for_ip(ip_address)

            if ignorelist_entries is None:
                log_error(
                    logger,
                    f"[ERROR] Failed to retrieve ignorelist entries for IP {ip_address}",
                )
                response.status = 500
                return {"error": "Failed to retrieve ignorelist entries"}

            response.content_type = "application/json"

            return json.dumps(ignorelist_entries)

        except Exception as e:
            log_error(
                logger,
                f"[ERROR] Failed to fetch ignorelist entries for IP {ip_address}: {e}",
            )
            response.status = 500
            return {"error": str(e)}
