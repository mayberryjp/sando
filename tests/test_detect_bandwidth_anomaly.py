import sqlite3
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from src.database.trafficstats import get_traffic_stats_for_ip
from src.detect.detect_bandwidth_anomaly import detect_bandwidth_anomaly


class BandwidthAnomalyTests(unittest.TestCase):
    NOW = datetime(2026, 12, 16, 9, 28)
    IP = "192.0.2.10"

    def setUp(self):
        prefix = "src.detect.detect_bandwidth_anomaly."
        for name, kwargs in (
            ("log_info", {}),
            ("get_localhosts_all", {"return_value": [{"ip_address": self.IP}]}),
            ("get_all_ips_traffic_status", {"return_value": {self.IP: True}}),
            ("datetime", {}),
            ("get_traffic_stats_for_ip", {}),
            ("handle_alert", {}),
        ):
            patcher = patch(prefix + name, **kwargs)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        self.datetime.now.return_value = self.NOW

    def detect(self, history, current, multiplier=None):
        self.get_traffic_stats_for_ip.return_value = [
            {
                "timestamp": (self.NOW - timedelta(hours=100 - index)).strftime(
                    "%Y-%m-%d:%H"
                ),
                "total_bytes": value,
            }
            for index, value in enumerate(history + [current])
        ]
        config = {} if multiplier is None else {
            "BandwidthAnomalyMuliplierThreshold": multiplier
        }
        detect_bandwidth_anomaly(config)
        self.get_traffic_stats_for_ip.assert_called_once_with(self.IP, hours=101)

    def test_four_normal_bursts_and_exact_threshold_do_not_alert(self):
        for current in (5_000_000, 10_000_000):
            with self.subTest(current=current):
                self.get_traffic_stats_for_ip.reset_mock()
                self.detect([100_000] * 96 + [5_000_000] * 4, current)
                self.handle_alert.assert_not_called()

    def test_larger_burst_alerts_without_contaminating_baseline(self):
        self.detect([100_000] * 96 + [5_000_000] * 4, 100_000_000)
        args = self.handle_alert.call_args.args
        self.assertIn("P99 Previous 100 Completed Hours: 5000000.00", args[2])
        self.assertEqual(args[7], "Threshold: 10000000.00")
        self.assertEqual(args[8], f"{self.IP}_BandwidthAnomaly_2026-12-16:09")

    def test_inclusive_interpolation_and_configured_multiplier(self):
        self.detect([100] * 98 + [1000, 2000], 3031, multiplier="3")
        self.assertEqual(
            self.handle_alert.call_args.args[7], "Threshold: 3030.00"
        )

    def test_missing_history_or_current_hour_does_not_alert(self):
        for history, current in (
            ([None] + [100] * 99, 1_000_000),
            ([100] * 100, None),
        ):
            with self.subTest(current=current):
                self.get_traffic_stats_for_ip.reset_mock()
                self.detect(history, current)
                self.handle_alert.assert_not_called()

    def test_zero_baseline_has_no_volume_floor(self):
        self.detect([0] * 100, 1)
        self.handle_alert.assert_called_once()
        self.assertEqual(self.handle_alert.call_args.args[7], "Threshold: 0.00")


class TrafficStatsHistoryTests(unittest.TestCase):
    def test_extended_window_includes_oldest_completed_local_hour(self):
        now = datetime(2026, 12, 16, 9, 28)
        current_hour = now.replace(minute=0)
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.executescript(
            """
            CREATE TABLE trafficstats (
                ip_address TEXT, timestamp TEXT, total_packets INTEGER,
                total_bytes INTEGER
            );
            CREATE TABLE alerts (ip_address TEXT, last_seen TEXT);
            """
        )
        for offset in range(102):
            timestamp = current_hour - timedelta(hours=offset)
            conn.execute(
                "INSERT INTO trafficstats VALUES (?, ?, 1, ?)",
                ("192.0.2.10", timestamp.strftime("%Y-%m-%d:%H"), offset),
            )
            conn.execute(
                "INSERT INTO alerts VALUES (?, ?)",
                ("192.0.2.10", timestamp.strftime("%Y-%m-%d %H:%M:%S")),
            )
        prefix = "src.database.trafficstats."
        with patch(prefix + "datetime") as clock, patch(
            prefix + "connect_to_db", return_value=conn
        ), patch(prefix + "disconnect_from_db"), patch(
            prefix + "log_info"
        ), patch(
            prefix + "log_error", side_effect=AssertionError
        ), patch(
            "src.database.core.insert_dbperformance"
        ), patch(
            "src.database.core.log_info"
        ):
            clock.now.return_value = now
            default = get_traffic_stats_for_ip("192.0.2.10")
            extended = get_traffic_stats_for_ip("192.0.2.10", hours=101)
        self.assertEqual(len(default), 100)
        self.assertEqual(default[-1]["total_bytes"], 99)
        self.assertEqual(len(extended), 101)
        self.assertEqual(extended[0]["timestamp"], "2026-12-16:09")
        self.assertEqual(extended[-1]["total_bytes"], 100)
        self.assertEqual(extended[-1]["alerts"], 1)
