import json
import sqlite3
import unittest
from unittest.mock import patch

from src.const import CONST_CREATE_ALERTS_SQL, CONST_CREATE_ALLFLOWS_SQL
from src.detect.detect_dead_connections import detect_dead_connections


class DeadConnectionDetectionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(CONST_CREATE_ALLFLOWS_SQL + CONST_CREATE_ALERTS_SQL)
        self.config = {
            "LocalNetworks": '[{"cidr": "192.0.2.0/24"}, {"cidr": "2001:db8:1::/64"}]',
            "DeadConnectionDetection": 2,
        }
        for module in ("src.database.allflows", "src.database.alerts"):
            for name, kwargs in (
                ("connect_to_db", {"return_value": self.conn}),
                ("disconnect_from_db", {}),
                ("log_info", {}),
                ("log_error", {}),
            ):
                patcher = patch(f"{module}.{name}", **kwargs)
                patcher.start()
                self.addCleanup(patcher.stop)
        for target, kwargs in (
            ("src.detect.detect_dead_connections.log_info", {}),
            ("src.detect.detect_dead_connections.log_error", {}),
            ("src.database.core.log_info", {}),
            ("src.database.core.insert_dbperformance", {}),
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

    def insert_flow(self, src, dst, src_port, dst_port):
        self.conn.execute(
            "INSERT INTO allflows "
            "(src_ip, dst_ip, src_port, dst_port, protocol, packets, bytes, times_seen, tags) "
            "VALUES (?, ?, ?, ?, 6, 3, 300, 2, 'ExistingTag;')",
            (src, dst, src_port, dst_port),
        )
        self.conn.commit()

    def test_details_protocol_and_tagging_use_the_destination_service(self):
        for src, dst, src_port, dst_port in (
            ("192.0.2.10", "198.51.100.20", 33920, 443),
            ("2001:db8:1::10", "2001:db8:2::20", 123, 8443),
        ):
            with self.subTest(src=src, dst_port=dst_port):
                self.conn.execute("DELETE FROM allflows")
                self.conn.execute("DELETE FROM alerts")
                for provider in self.providers:
                    provider.reset_mock()
                self.insert_flow(src, dst, src_port, dst_port)

                detect_dead_connections(self.config)

                alert = self.conn.execute(
                    "SELECT id, ip_address, flow, alert_enrichment_1, "
                    "alert_enrichment_2, times_seen FROM alerts"
                ).fetchone()
                self.assertIsNotNone(alert)
                identifier, owner, flow, peer, details, times_seen = alert
                self.assertEqual(
                    (identifier, owner, peer, details, times_seen),
                    (
                        f"{src}_{dst}_6_{dst_port}_DeadConnection",
                        src,
                        dst,
                        str(dst_port),
                        1,
                    ),
                )
                self.assertEqual(
                    json.loads(flow)[:7],
                    [src, dst, src_port, dst_port, 6, 3, 300],
                )
                self.assertEqual(
                    self.conn.execute("SELECT tags FROM allflows").fetchone()[0],
                    "ExistingTag;DeadConnectionDetection;",
                )
                detect_dead_connections(self.config)
                self.assertEqual(
                    self.conn.execute(
                        "SELECT COUNT(*), SUM(times_seen) FROM alerts"
                    ).fetchone(),
                    (1, 1),
                )
                for provider in self.providers:
                    provider.assert_called_once()
                    self.assertIn(
                        f"Destination: {dst}:{dst_port}\nProtocol: 6\n",
                        provider.call_args.args[0],
                    )

    def test_packet_count_changes_do_not_create_a_new_alert_identity(self):
        self.insert_flow("192.0.2.10", "198.51.100.20", 33920, 443)
        detect_dead_connections(self.config)
        self.conn.execute("UPDATE allflows SET packets = 4, tags = 'ExistingTag;'")
        self.conn.commit()

        detect_dead_connections(self.config)

        self.assertEqual(
            self.conn.execute("SELECT id, times_seen FROM alerts").fetchall(),
            [("192.0.2.10_198.51.100.20_6_443_DeadConnection", 2)],
        )
        for provider in self.providers:
            provider.assert_called_once()


if __name__ == "__main__":
    unittest.main()
