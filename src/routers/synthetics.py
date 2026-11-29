import logging
import sqlite3

from bottle import response

from src.database.synthetics import get_synthetic_stats
from src.utils.locallogging import log_warn


def setup_synthetics_routes(app):
    @app.get("/api/synthetics")
    def synthetic_stats():
        response.content_type = "application/json"
        try:
            return get_synthetic_stats()
        except sqlite3.Error as exc:
            log_warn(
                logging.getLogger(__name__),
                f"[WARN] Synthetic statistics unavailable: {exc}",
            )
            response.status = 503
            return {"error": "Synthetic statistics unavailable"}
