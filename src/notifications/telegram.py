import logging
import os

import requests

from src.const import CONST_SITE, IS_CONTAINER, VERSION
from src.database.configuration import get_config_settings
from src.notifications.formatting import format_alert_message
from src.utils.locallogging import log_error, log_info, log_warn

if IS_CONTAINER:
    SITE = os.getenv("SITE", CONST_SITE)


def _telegram_enabled(config_dict):
    config_dict = config_dict or {}
    return str(config_dict.get("TelegramEnabled", "")).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
        "enabled",
    )


def _telegram_configured(config_dict):
    config_dict = config_dict or {}
    return (
        bool(config_dict.get("TelegramBotToken"))
        and bool(config_dict.get("TelegramChatId"))
        and _telegram_enabled(config_dict)
    )


def send_telegram_message(message, flow, local_ip=None, local_description=None):
    """
    Sends a message to a Telegram group chat.

    Args:
        message (str): The message to send.
        flow: The flow data associated with the alert.
    """
    logger = logging.getLogger(__name__)
    try:
        config_dict = get_config_settings()
        if not _telegram_configured(config_dict):
            return

        header = f"⚠️ SANDO Security Alert - {SITE}\n\n"
        enriched_message = format_alert_message(
            message, flow, local_ip, local_description, escape_descriptions=True
        )
        formatted_message = header + enriched_message

        url = (
            f"https://api.telegram.org/bot{config_dict['TelegramBotToken']}/sendMessage"
        )
        payload = {
            "chat_id": config_dict["TelegramChatId"],
            "text": formatted_message,
            "parse_mode": "HTML",
        }
        response = requests.post(url, json=payload, timeout=60)
        if response.status_code == 200:
            log_info(logger, "[INFO] Telegram message sent successfully.")
        else:
            log_error(
                logger,
                f"[ERROR] Failed to send Telegram message. Status code: {response.status_code}, Response: {response.text}",
            )
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Exception occurred while sending Telegram message: {e}",
        )


def send_test_telegram_message():
    """
    Sends a test message to a Telegram group chat at startup if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are set.
    """
    logger = logging.getLogger(__name__)
    try:
        config_dict = get_config_settings()
        if not _telegram_configured(config_dict):
            log_warn(
                logger,
                "[WARN] TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not set. Skipping test Telegram message.",
            )
            return

        message = f"SANDO is online - running version {VERSION} at {SITE}."
        url = (
            f"https://api.telegram.org/bot{config_dict['TelegramBotToken']}/sendMessage"
        )
        payload = {
            "chat_id": config_dict["TelegramChatId"],
            "text": message,
            "parse_mode": "HTML",
        }
        response = requests.post(url, json=payload, timeout=60)
        if response.status_code == 200:
            log_info(logger, "[INFO] Test Telegram message sent successfully.")
        else:
            log_error(
                logger,
                f"[ERROR] Failed to send test Telegram message. Status code: {response.status_code}, Response: {response.text}",
            )
    except Exception as e:
        log_error(
            logger,
            f"[ERROR] Exception occurred while sending test Telegram message: {e}",
        )
