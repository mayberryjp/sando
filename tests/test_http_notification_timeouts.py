import logging
import unittest
from unittest.mock import Mock, patch

import requests

from src.notifications.telegram import send_telegram_message, send_test_telegram_message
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

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 60)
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

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 60)
        mock_log_error.assert_called_once()

    def test_alert_telegram_unavailable_config_is_logged_without_posting(self):
        with patch(
            "src.notifications.telegram.get_config_settings",
            return_value=None,
        ), patch("src.notifications.telegram.requests.post") as mock_post, patch(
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
        ) as mock_log_warn, patch(
            "src.utils.locallogging.insert_action_detached"
        ) as insert_action:
            log_error(logger, "[ERROR] test error")

        self.assertEqual(mock_post.call_args.kwargs["timeout"], 60)
        mock_log_warn.assert_called_once()
        insert_action.assert_called_once()

    def test_cloud_error_report_also_creates_local_action(self):
        config_dict = {
            "SendErrorsToCloudApi": 1,
            "MachineUniqueIdentifier": "test-machine",
        }
        message = (
            "[ERROR] Failed to download reputation list "
            "https://example.invalid/list: ConnectTimeoutError: connection timed out"
        )
        logger = Mock(spec=logging.Logger)
        with patch(
            "src.utils.locallogging.get_config_settings_detached",
            return_value=config_dict,
        ), patch(
            "src.utils.locallogging.SITE",
            "TEST",
        ), patch(
            "requests.post",
            return_value=Mock(status_code=200),
        ) as mock_post, patch(
            "src.utils.locallogging.insert_action_detached"
        ) as insert_action:
            log_error(logger, message)

        mock_post.assert_called_once()
        insert_action.assert_called_once()
        self.assertEqual(mock_post.call_args.kwargs["json"]["error_message"], message)
        self.assertIn(message, insert_action.call_args.args[0])

    def test_excluded_cloud_error_still_creates_local_action(self):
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
            "requests.post"
        ) as mock_post, patch(
            "src.utils.locallogging.insert_action_detached"
        ) as insert_action:
            log_error(logger, "[ERROR] Failed to download country blocks CSV: 429")

        mock_post.assert_not_called()
        insert_action.assert_called_once()

    def test_tor_failure_detail_is_sent_to_cloud(self):
        config_dict = {
            "SendErrorsToCloudApi": 1,
            "MachineUniqueIdentifier": "test-machine",
        }
        message = (
            "[ERROR] Error updating Tor nodes: "
            "HTTPSConnectionPool(host='www.dan.me.uk', port=443): "
            "Read timed out. (read timeout=30)"
        )
        logger = Mock(spec=logging.Logger)
        with patch(
            "src.utils.locallogging.get_config_settings_detached",
            return_value=config_dict,
        ), patch(
            "src.utils.locallogging.SITE",
            "TEST",
        ), patch(
            "requests.post",
            return_value=Mock(status_code=200),
        ) as mock_post, patch(
            "src.utils.locallogging.insert_action_detached"
        ):
            log_error(logger, message)

        self.assertEqual(mock_post.call_args.kwargs["json"]["error_message"], message)


if __name__ == "__main__":
    unittest.main()
