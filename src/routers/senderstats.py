import ipaddress
import logging
import sqlite3

from bottle import request, response

from src.database.senderstats import get_sender_stats
from src.utils.locallogging import log_error, log_warn


def setup_senderstats_routes(app):
    @app.get("/api/senderstats")
    def sender_stats():
        logger = logging.getLogger(__name__)
        response.content_type = "application/json"
        try:
            sender_ip = request.query.get("sender_ip")
            if sender_ip is not None:
                sender_ip = str(ipaddress.ip_address(sender_ip))
            collector = request.query.get("collector")
            if collector is not None and collector not in ("netflow", "ipfix"):
                raise ValueError("collector must be netflow or ipfix")
        except ValueError as exc:
            log_warn(logger, f"[WARN] Invalid sender statistics query: {exc}")
            response.status = 400
            return {"error": str(exc)}
        try:
            return get_sender_stats(sender_ip=sender_ip, collector=collector)
        except sqlite3.Error as exc:
            log_error(logger, f"[ERROR] Failed to retrieve sender statistics: {exc}")
            response.status = 500
            return {"error": "Failed to retrieve sender statistics"}
