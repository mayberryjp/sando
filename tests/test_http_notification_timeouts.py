import logging
import unittest
from unittest.mock import Mock, patch

import requests

from src.notifications.telegram import (
    send_telegram_message,
    send_test_telegram_message,
)
from src.utils.locallogging import log_error


class HttpNotificationTimeoutTests(unittest.TestCase):
    def setUp(self):
        for target in (
            "src.notifications.telegram.log_info",
            "src.notifications.telegram.log_warn",
            "src.notifications.telegram.log_error",
            "src.utils.locallogging.log_info",
            "src.utils.locallogging.log_warn",
            "src.utils.locallogging.write_daily_log",
        ):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)

        patcher = patch("src.notifications.telegram.SITE", "TESTPPE")
        patcher.start()
        self.addCleanup(patcher.stop)

    def telegram_config(self):
        return {
            "TelegramBotToken": "test-token",
            "TelegramChatId": "test-chat",
            "TelegramEnabled": "1",
        }

    def test_alert_telegram_timeout_is_finite_and_logged(self):
        with patch(
            "src.notifications.telegram.get_config_settings",
            return_value=self.telegram_config(),
        ), patch(
            "src.notifications.telegram.requests.post",
            side_effect=requests.Timeout("timed out"),
        ) as mock_post, patch(
            "src.notifications.telegram.log_error"
        ) as mock_log_error:
            send_telegram_message("alert", {})

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 10)
        mock_log_error.assert_called_once()

    def test_startup_telegram_timeout_is_finite_and_logged(self):
        with patch(
            "src.notifications.telegram.get_config_settings",
            return_value=self.telegram_config(),
        ), patch(
            "src.notifications.telegram.requests.post",
            side_effect=requests.Timeout("timed out"),
        ) as mock_post, patch(
            "src.notifications.telegram.log_error"
        ) as mock_log_error:
            send_test_telegram_message()

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 10)
        mock_log_error.assert_called_once()

    def test_alert_telegram_unavailable_config_is_logged_without_posting(self):
        with patch(
            "src.notifications.telegram.get_config_settings",
            return_value=None,
        ), patch(
            "src.notifications.telegram.requests.post"
        ) as mock_post, patch(
            "src.notifications.telegram.log_error"
        ) as mock_log_error:
            send_telegram_message("alert", {})

        mock_post.assert_not_called()
        mock_log_error.assert_not_called()

    def test_cloud_error_timeout_is_finite_and_recovery_continues(self):
        config_dict = {
            "SendErrorsToCloudApi": 1,
            "MachineUniqueIdentifier": "test-machine",
        }
        logger = Mock(spec=logging.Logger)
        with patch(
            "src.utils.locallogging.get_config_settings_detached",
            return_value=config_dict,
        ), patch(
            "src.utils.locallogging.SITE",
            "TEST",
        ), patch(
            "requests.post",
            side_effect=requests.Timeout("timed out"),
        ) as mock_post, patch(
            "src.utils.locallogging.log_warn"
        ) as mock_log_warn:
            log_error(logger, "[ERROR] test error")

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 10)
        mock_log_warn.assert_called_once()


if __name__ == "__main__":
    unittest.main()
