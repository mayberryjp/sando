import json
import sqlite3
import unittest
from unittest.mock import patch

from src.const import CONST_CREATE_ALERTS_SQL
from src.detect.local_flows_detection import local_flows_detection
from src.utils.detections import run_detectors


class LocalFlowDetectionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(CONST_CREATE_ALERTS_SQL)
        self.config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.0.2.0/24", "router": "192.0.2.1"},
                    {"cidr": "198.51.100.0/24"},
                    {"cidr": "2001:db8:1::/64"},
                    {"cidr": "2001:db8:2::/64"},
                ]
            ),
            "LocalFlowsDetection": 2,
        }
        for target, kwargs in (
            ("src.detect.local_flows_detection.log_info", {}),
            ("src.database.alerts.connect_to_db", {"return_value": self.conn}),
            ("src.database.alerts.disconnect_from_db", {}),
            ("src.database.alerts.log_info", {}),
            ("src.database.alerts.log_error", {}),
            ("src.notifications.core.get_localhost_by_ip", {"return_value": None}),
            ("src.notifications.core.log_info", {}),
            ("src.notifications.core.log_warn", {}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.providers = []
        for name in ("send_telegram_message", "send_discord_message"):
            patcher = patch(f"src.notifications.core.{name}")
            self.providers.append(patcher.start())
            self.addCleanup(patcher.stop)

    def flow(self, src, dst, src_port=55000, dst_port=443, protocol=6):
        return [
            src,
            dst,
            src_port,
            dst_port,
            protocol,
            3,
            300,
            "2026-12-01 10:00:00",
            "2026-12-01 10:00:01",
            "2026-12-01 10:00:02",
            1,
            "CustomTag;",
        ]

    def test_replies_and_reconnects_share_one_service_alert_and_notification(self):
        for client, server, protocol, row_type in (
            ("192.0.2.10", "198.51.100.20", 6, list),
            ("192.0.2.10", "198.51.100.20", 17, tuple),
            ("2001:db8:1::10", "2001:db8:2::20", 6, tuple),
            ("2001:db8:1::10", "2001:db8:2::20", 17, list),
        ):
            with self.subTest(client=client, protocol=protocol):
                self.conn.execute("DELETE FROM alerts")
                for provider in self.providers:
                    provider.reset_mock()
                reply = row_type(self.flow(server, client, 443, 55000, protocol))
                rows = [
                    reply,
                    row_type(self.flow(client, server, 55000, 443, protocol)),
                    row_type(self.flow(client, server, 55001, 443, protocol)),
                ]
                originals = [row[:] for row in rows]
                local_flows_detection(rows, self.config)
                alerts = self.conn.execute(
                    "SELECT id, ip_address, flow, alert_enrichment_1, "
                    "alert_enrichment_2, times_seen FROM alerts"
                ).fetchall()
                self.assertEqual(len(alerts), 1)
                identifier, owner, flow, peer, port, times_seen = alerts[0]
                expected_flow = [client, server, 55000, 443] + list(reply[4:])
                self.assertEqual(
                    (owner, json.loads(flow), peer, port, times_seen),
                    (client, expected_flow, server, "443", 3),
                )
                self.assertEqual(
                    identifier,
                    f"{client}_{server}_{protocol}_443_LocalFlowsDetection",
                )
                self.assertEqual(rows, originals)
                for provider in self.providers:
                    provider.assert_called_once_with(
                        f"Flow involves two local hosts: {client} and {server}",
                        expected_flow,
                        local_ip=client,
                        local_description="",
                    )

    def test_distinct_clients_servers_protocols_and_services_stay_separate(self):
        rows = [
            self.flow("192.0.2.10", "198.51.100.20"),
            self.flow("192.0.2.11", "198.51.100.20"),
            self.flow("192.0.2.10", "198.51.100.21"),
            self.flow("192.0.2.10", "198.51.100.20", protocol=17),
            self.flow("192.0.2.10", "198.51.100.20", dst_port=8443),
        ]
        local_flows_detection(rows, self.config)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 5
        )
        for provider in self.providers:
            self.assertEqual(provider.call_count, 5)

    def test_equal_ports_and_non_transport_flows_keep_reported_direction(self):
        rows = [
            self.flow("192.0.2.10", "198.51.100.20", 123, 123, 17),
            self.flow("198.51.100.20", "192.0.2.10", 123, 123, 17),
            self.flow("192.0.2.10", "198.51.100.20", 0, 8, 1),
            self.flow("198.51.100.20", "192.0.2.10", 0, 0, 47),
        ]
        for row in rows:
            with self.subTest(row=row), patch(
                "src.detect.local_flows_detection.handle_alert"
            ) as alert:
                local_flows_detection([row], self.config)
                alert.assert_called_once()
                self.assertEqual(alert.call_args.args[3:5], (row[0], row))
                self.assertEqual(alert.call_args.args[6:8], (row[1], row[3]))
                if row[4] not in (6, 17):
                    self.assertEqual(
                        alert.call_args.args[8],
                        f"{row[0]}_{row[1]}_{row[4]}_{row[2]}_{row[3]}_LocalFlowsDetection",
                    )

    def test_nonlocal_and_router_endpoints_remain_excluded(self):
        rows = [
            self.flow("203.0.113.10", "192.0.2.10"),
            self.flow("192.0.2.10", "203.0.113.10"),
            self.flow("192.0.2.1", "198.51.100.20"),
            self.flow("198.51.100.20", "192.0.2.1"),
        ]
        local_flows_detection(rows, self.config)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0
        )
        for provider in self.providers:
            provider.assert_not_called()

    def test_normalizing_an_alert_does_not_change_later_detectors_flow(self):
        row = self.flow("198.51.100.20", "192.0.2.10", 443, 55000)
        original = row[:]
        with patch("src.utils.detections.detect_high_risk_ports") as later_detector:
            run_detectors([row], dict(self.config, HighRiskPortDetection=1))
        later_detector.assert_called_once_with(
            [original], dict(self.config, HighRiskPortDetection=1)
        )
        self.assertEqual(row, original)
        stored = json.loads(self.conn.execute("SELECT flow FROM alerts").fetchone()[0])
        self.assertEqual(stored[:4], ["192.0.2.10", "198.51.100.20", 55000, 443])


if __name__ == "__main__":
    unittest.main()
