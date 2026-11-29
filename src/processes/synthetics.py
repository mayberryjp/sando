import logging
import threading
import time

from src.const import CONST_SYNTHETICS_INTERVAL
from src.database.configuration import get_config_settings
from src.database.synthetics import delete_aged_synthetics
from src.utils.locallogging import log_info, log_warn
from src.utils.synthetics import send_probe


def run_synthetics(stop_event=None):
    stop_event = stop_event if stop_event is not None else threading.Event()
    logger = logging.getLogger(__name__)
    next_send = time.monotonic()
    log_info(logger, "[INFO] Synthetic flow worker started")
    while not stop_event.is_set():
        config_dict = get_config_settings() or {}
        if int(config_dict.get("CollectorInitialized", 0)) == 1:
            try:
                delete_aged_synthetics()
            except Exception as exc:
                log_warn(logger, f"[WARN] Synthetic retention failed: {exc}")
            if int(config_dict.get("StartSynthetics", 1)) == 1:
                for collector, key in (
                    ("netflow", "StartCollector"),
                    ("ipfix", "StartIpfixCollector"),
                ):
                    if int(config_dict.get(key, 1)) != 1:
                        continue
                    try:
                        send_probe(collector, config_dict)
                    except Exception as exc:
                        log_warn(
                            logger, f"[WARN] Synthetic {collector} send failed: {exc}"
                        )
        next_send += CONST_SYNTHETICS_INTERVAL
        now = time.monotonic()
        # Do not emit catch-up bursts after a pause or a slow send.
        if next_send < now:
            next_send = now + CONST_SYNTHETICS_INTERVAL
        stop_event.wait(max(0, next_send - now))


if __name__ == "__main__":
    run_synthetics()
