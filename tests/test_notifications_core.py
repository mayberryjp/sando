import unittest
from unittest.mock import patch

from src.notifications.core import handle_alert


class CoreNotificationTests(unittest.TestCase):
    def setUp(self):
        for name in ("log_info", "log_warn", "log_error"):
            patcher = patch(f"src.notifications.core.{name}")
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_handle_alert_sends_discord_for_new_alerts(self):
        with patch(
            "src.notifications.core.get_localhost_by_ip", return_value=None
        ), patch(
            "src.notifications.core.log_alert_to_db", return_value="insert"
        ), patch(
            "src.notifications.core.send_telegram_message"
        ) as mock_telegram, patch(
            "src.notifications.core.send_discord_message"
        ) as mock_discord:
            result = handle_alert(
                {"NewOutboundDetection": 2},
                "NewOutboundDetection",
                "alert message",
                "192.0.2.10",
                {"flow": "data"},
                "category",
                "enrichment_1",
                "enrichment_2",
                "hash",
            )

        self.assertEqual(result, "insert")
        for provider in (mock_telegram, mock_discord):
            provider.assert_called_once_with(
                "alert message",
                {"flow": "data"},
                local_ip="192.0.2.10",
                local_description="",
            )

    def test_handle_alert_sends_discord_for_level_three_updates(self):
        with patch(
            "src.notifications.core.get_localhost_by_ip", return_value=None
        ), patch(
            "src.notifications.core.log_alert_to_db", return_value="update"
        ), patch(
            "src.notifications.core.send_telegram_message"
        ) as mock_telegram, patch(
            "src.notifications.core.send_discord_message"
        ) as mock_discord:
            result = handle_alert(
                {"NewOutboundDetection": 3},
                "NewOutboundDetection",
                "alert message",
                "192.0.2.10",
                {"flow": "data"},
                "category",
                "enrichment_1",
                "enrichment_2",
                "hash",
            )

        self.assertEqual(result, "update")
        for provider in (mock_telegram, mock_discord):
            provider.assert_called_once_with(
                "alert message",
                {"flow": "data"},
                local_ip="192.0.2.10",
                local_description="",
            )

    def test_handle_alert_does_not_send_update_notifications_at_level_two(self):
        with patch(
            "src.notifications.core.get_localhost_by_ip", return_value=None
        ), patch(
            "src.notifications.core.log_alert_to_db", return_value="update"
        ), patch(
            "src.notifications.core.send_telegram_message"
        ) as mock_telegram, patch(
            "src.notifications.core.send_discord_message"
        ) as mock_discord:
            result = handle_alert(
                {"NewOutboundDetection": 2},
                "NewOutboundDetection",
                "alert message",
                "192.0.2.10",
                {"flow": "data"},
                "category",
                "enrichment_1",
                "enrichment_2",
                "hash",
            )

        self.assertEqual(result, "update")
        mock_telegram.assert_not_called()
        mock_discord.assert_not_called()

    def test_telegram_failure_does_not_skip_discord_for_new_alert(self):
        with patch(
            "src.notifications.core.get_localhost_by_ip", return_value=None
        ), patch(
            "src.notifications.core.log_alert_to_db", return_value="insert"
        ), patch(
            "src.notifications.core.send_telegram_message",
            side_effect=RuntimeError("telegram unavailable"),
        ), patch(
            "src.notifications.core.send_discord_message"
        ) as mock_discord, patch(
            "src.notifications.core.log_error"
        ) as mock_log_error:
            result = handle_alert(
                {"NewOutboundDetection": 2},
                "NewOutboundDetection",
                "alert message",
                "192.0.2.10",
                {"flow": "data"},
                "category",
                "enrichment_1",
                "enrichment_2",
                "hash",
            )

        self.assertEqual(result, "insert")
        mock_discord.assert_called_once()
        mock_log_error.assert_called_once()

    def test_telegram_failure_does_not_skip_discord_for_level_three_update(self):
        with patch(
            "src.notifications.core.get_localhost_by_ip", return_value=None
        ), patch(
            "src.notifications.core.log_alert_to_db", return_value="update"
        ), patch(
            "src.notifications.core.send_telegram_message",
            side_effect=RuntimeError("telegram unavailable"),
        ), patch(
            "src.notifications.core.send_discord_message"
        ) as mock_discord, patch(
            "src.notifications.core.log_error"
        ) as mock_log_error:
            result = handle_alert(
                {"NewOutboundDetection": 3},
                "NewOutboundDetection",
                "alert message",
                "192.0.2.10",
                {"flow": "data"},
                "category",
                "enrichment_1",
                "enrichment_2",
                "hash",
            )

        self.assertEqual(result, "update")
        mock_discord.assert_called_once()
        mock_log_error.assert_called_once()


if __name__ == "__main__":
    unittest.main()
