import json
import sqlite3
import unittest
from unittest.mock import patch

from src.const import CONST_CREATE_ALERTS_SQL
from src.detect.foreign_flows_detection import foreign_flows_detection


class ForeignFlowDetectionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(CONST_CREATE_ALERTS_SQL)
        self.config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.0.2.0/24"},
                    {"cidr": "2001:db8:1::/64"},
                ]
            ),
            "ForeignFlowsDetection": 2,
        }
        for target, kwargs in (
            ("src.detect.foreign_flows_detection.log_info", {}),
            ("src.database.alerts.connect_to_db", {"return_value": self.conn}),
            ("src.database.alerts.disconnect_from_db", {}),
            ("src.database.alerts.log_info", {}),
            ("src.notifications.core.get_localhost_by_ip", {"return_value": None}),
            ("src.notifications.core.log_info", {}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.providers = []
        for name in ("send_telegram_message", "send_discord_message"):
            patcher = patch(f"src.notifications.core.{name}")
            self.providers.append(patcher.start())
            self.addCleanup(patcher.stop)

    def flow(
        self,
        src="10.1.50.9",
        dst="10.2.20.35",
        src_port=49383,
        dst_port=8123,
        protocol=6,
    ):
        return [
            src,
            dst,
            src_port,
            dst_port,
            protocol,
            3,
            300,
            "2026-12-15 22:10:10",
            "2026-12-15 22:10:11",
            "2026-12-15 22:10:12",
            1,
            "CustomTag;",
        ]

    def test_replies_and_reconnects_share_one_service_alert_and_notification(self):
        for client, server, protocol, row_type in (
            ("10.1.50.9", "10.2.20.35", 6, list),
            ("10.1.50.9", "10.2.20.35", 17, tuple),
            ("2001:db8:2::9", "2001:db8:3::35", 6, tuple),
            ("2001:db8:2::9", "2001:db8:3::35", 17, list),
        ):
            with self.subTest(client=client, protocol=protocol):
                self.conn.execute("DELETE FROM alerts")
                for provider in self.providers:
                    provider.reset_mock()
                reply = row_type(self.flow(server, client, 8123, 49383, protocol))
                rows = [reply] + [
                    row_type(self.flow(client, server, source_port, 8123, protocol))
                    for source_port in (49383, 49382, 49376)
                ]
                originals = [row[:] for row in rows]
                foreign_flows_detection(rows, self.config)
                alerts = self.conn.execute(
                    "SELECT id, ip_address, flow, alert_enrichment_1, "
                    "alert_enrichment_2, times_seen FROM alerts"
                ).fetchall()
                self.assertEqual(len(alerts), 1)
                identifier, owner, flow, peer, port, times_seen = alerts[0]
                expected_flow = [client, server, 49383, 8123] + list(reply[4:])
                self.assertEqual(
                    (owner, json.loads(flow), peer, port, times_seen),
                    (client, expected_flow, server, "8123", 4),
                )
                self.assertEqual(
                    identifier,
                    f"{client}_{server}_{protocol}_8123_ForeignFlowsDetection",
                )
                self.assertEqual(rows, originals)
                for provider in self.providers:
                    provider.assert_called_once_with(
                        f"Flow involves two foreign hosts: {client} and {server}",
                        expected_flow,
                        local_ip=client,
                        local_description="",
                    )

    def test_distinct_clients_servers_protocols_and_services_stay_separate(self):
        rows = [
            self.flow(),
            self.flow(src="10.1.50.10"),
            self.flow(dst="10.2.20.36"),
            self.flow(protocol=17),
            self.flow(dst_port=8443),
        ]
        foreign_flows_detection(rows, self.config)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 5
        )
        for provider in self.providers:
            self.assertEqual(provider.call_count, 5)

    def test_equal_ports_and_non_transport_flows_keep_reported_direction(self):
        rows = [
            self.flow(src_port=8123),
            self.flow("10.2.20.35", "10.1.50.9", 8123, 8123),
            self.flow(src_port=8123, protocol=17),
            self.flow("10.2.20.35", "10.1.50.9", 8123, 8123, 17),
            self.flow(src_port=0, dst_port=8, protocol=1),
            self.flow(src_port=0, dst_port=0, protocol=47),
        ]
        for row in rows:
            with self.subTest(row=row), patch(
                "src.detect.foreign_flows_detection.handle_alert"
            ) as alert:
                foreign_flows_detection([row], self.config)
                alert.assert_called_once()
                self.assertEqual(alert.call_args.args[3:5], (row[0], row))
                self.assertEqual(alert.call_args.args[6:8], (row[1], row[3]))
                if row[4] not in (6, 17):
                    self.assertEqual(
                        alert.call_args.args[8],
                        f"{row[0]}_{row[1]}_{row[4]}_{row[2]}_{row[3]}_ForeignFlowsDetection",
                    )

    def test_local_endpoints_remain_excluded(self):
        rows = [
            self.flow(src="192.0.2.10"),
            self.flow(dst="192.0.2.10"),
            self.flow("192.0.2.10", "192.0.2.20"),
            self.flow("2001:db8:1::10", "2001:db8:2::20"),
            self.flow("2001:db8:2::20", "2001:db8:1::10"),
        ]
        foreign_flows_detection(rows, self.config)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0
        )
        for provider in self.providers:
            provider.assert_not_called()


if __name__ == "__main__":
    unittest.main()
