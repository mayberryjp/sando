import json
import sqlite3
import unittest
from datetime import datetime
from unittest.mock import patch

from src.const import CONST_CREATE_ALERTS_SQL, CONST_CREATE_ALLFLOWS_SQL
from src.database import common
from src.database.allflows import get_dead_connections_from_database
from src.database.configuration import get_local_network_cidrs
from src.detect.detect_dead_connections import detect_dead_connections
from src.utils.network import is_ip_in_range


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

    def insert_flow(self, src, dst, src_port, dst_port, last_seen=None):
        self.conn.execute(
            "INSERT INTO allflows "
            "(src_ip, dst_ip, src_port, dst_port, protocol, packets, bytes, times_seen, tags, last_seen) "
            "VALUES (?, ?, ?, ?, 6, 3, 300, 2, 'ExistingTag;', ?)",
            (
                src,
                dst,
                src_port,
                dst_port,
                last_seen or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        self.conn.commit()

    def test_seven_day_window_includes_boundary_and_excludes_old_or_unknown_activity(self):
        for incoming in (False, True):
            for last_seen, expected_count in (
                ("2026-12-10 11:59:59", 0),
                ("2026-12-10 12:00:00", 1),
                ("2026-12-17 11:00:00", 1),
                (None, 0),
            ):
                with self.subTest(incoming=incoming, last_seen=last_seen):
                    self.conn.execute("DELETE FROM allflows")
                    flow = ("192.0.2.10", "198.51.100.20", 50000, 443)
                    if incoming:
                        flow = (flow[1], flow[0], flow[3], flow[2])
                    self.insert_flow(*flow)
                    self.conn.execute(
                        "UPDATE allflows SET last_seen = ?", (last_seen,)
                    )

                    with patch("src.database.allflows.datetime") as clock:
                        clock.now.return_value = datetime(2026, 12, 17, 12)
                        rows = get_dead_connections_from_database({"192.0.2.0/24"})

                    self.assertEqual(len(rows), expected_count)
                    if rows:
                        self.assertEqual(rows[0][5:7], (3, 300))

    def test_old_members_do_not_contribute_packets_or_receive_detection_tags(self):
        local, peer = "192.0.2.10", "198.51.100.20"
        self.insert_flow(local, peer, 50000, 443, "2000-01-01 00:00:00")
        self.insert_flow(peer, local, 443, 50001, "2000-01-01 00:00:00")
        self.insert_flow(local, peer, 50002, 443)
        self.conn.execute("UPDATE allflows SET packets = 2 WHERE src_port = 50002")
        self.assertEqual(get_dead_connections_from_database({"192.0.2.0/24"}), [])
        self.conn.execute("UPDATE allflows SET packets = 3 WHERE src_port = 50002")

        detect_dead_connections(self.config)

        flow = self.conn.execute("SELECT flow FROM alerts").fetchone()[0]
        self.assertEqual(json.loads(flow)[5:7], [3, 300])
        self.assertEqual(
            self.conn.execute(
                "SELECT src_port, tags FROM allflows ORDER BY src_port"
            ).fetchall(),
            [
                (443, "ExistingTag;"),
                (50000, "ExistingTag;"),
                (50002, "ExistingTag;DeadConnectionDetection;"),
            ],
        )

    def test_old_reverse_traffic_still_excludes_recent_candidates(self):
        for incoming in (False, True):
            with self.subTest(incoming=incoming):
                self.conn.execute("DELETE FROM allflows")
                flow = ("192.0.2.10", "198.51.100.20", 50000, 443)
                if incoming:
                    flow = (flow[1], flow[0], flow[3], flow[2])
                self.insert_flow(*flow)
                self.insert_flow(
                    flow[1], flow[0], flow[3], flow[2], "2000-01-01 00:00:00"
                )
                self.assertEqual(
                    get_dead_connections_from_database({"192.0.2.0/24"}), []
                )

    def test_index_migration_preserves_flows_is_repeatable_and_supports_range_search(self):
        self.insert_flow("192.0.2.10", "198.51.100.20", 50000, 443)
        before = self.conn.execute("SELECT * FROM allflows").fetchall()
        self.conn.execute("DROP INDEX IF EXISTS idx_allflows_last_seen")
        with patch(
            "src.database.common.connect_to_db", return_value=self.conn
        ), patch("src.database.common.disconnect_from_db"):
            self.assertTrue(common.update_database_schema("23", "24"))
            self.assertTrue(common.update_database_schema("23", "24"))
        self.assertEqual(self.conn.execute("SELECT * FROM allflows").fetchall(), before)

        from src.database.core import run_timed_query

        with patch(
            "src.database.allflows.run_timed_query", wraps=run_timed_query
        ) as timed_query:
            self.assertEqual(
                len(get_dead_connections_from_database({"192.0.2.0/24"})), 1
            )
        args, kwargs = timed_query.call_args
        plan = self.conn.execute(
            "EXPLAIN QUERY PLAN " + args[1], kwargs["params"]
        ).fetchall()
        self.assertTrue(
            any(
                "SEARCH a1 USING INDEX idx_allflows_last_seen" in row[3]
                and "last_seen>?" in row[3]
                for row in plan
            ),
            plan,
        )

    def test_index_migration_failure_is_reported_to_schema_updater(self):
        with patch(
            "src.database.common.connect_to_db", return_value=None
        ), patch("src.database.common.log_error") as error:
            self.assertFalse(common.update_database_schema("23", "24"))
            error.assert_called()
        with patch(
            "src.database.common.connect_to_db", return_value=self.conn
        ), patch("src.database.common.disconnect_from_db"), patch(
            "src.database.common.log_error"
        ) as error:
            self.conn.execute("DROP TABLE allflows")
            self.assertFalse(common.update_database_schema("23", "24"))
            error.assert_called()

    def test_details_protocol_and_tagging_use_the_destination_service(self):
        for src, dst, src_port, dst_port in (
            ("192.0.2.10", "198.51.100.20", 33920, 443),
            ("2001:db8:1::10", "2001:db8:2::20", 50000, 8443),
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
                    [src, dst, 0, dst_port, 6, 3, 300],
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

    def test_incoming_dead_connections_use_local_source_and_tag_stored_flow(self):
        for local, remote in (
            ("192.0.2.10", "198.51.100.20"),
            ("2001:db8:1::10", "2001:db8:2::20"),
        ):
            with self.subTest(local=local):
                self.conn.execute("DELETE FROM allflows")
                self.conn.execute("DELETE FROM alerts")
                for provider in self.providers:
                    provider.reset_mock()
                self.insert_flow(remote, local, 443, 33920)

                detect_dead_connections(self.config)

                alerts = self.conn.execute(
                    "SELECT ip_address, flow, alert_enrichment_1, "
                    "alert_enrichment_2 FROM alerts"
                ).fetchall()
                self.assertEqual(len(alerts), 1)
                owner, flow, peer, port = alerts[0]
                self.assertEqual((owner, peer, port), (local, remote, "443"))
                self.assertEqual(
                    json.loads(flow)[:7],
                    [local, remote, 0, 443, 6, 3, 300],
                )
                self.assertEqual(
                    self.conn.execute(
                        "SELECT src_ip, dst_ip, src_port, dst_port, tags FROM allflows"
                    ).fetchone(),
                    (remote, local, 443, 33920, "ExistingTag;DeadConnectionDetection;"),
                )
                detect_dead_connections(self.config)
                for provider in self.providers:
                    provider.assert_called_once()

    def test_query_normalizes_only_flows_with_an_external_source(self):
        for flow in (
            ("192.0.2.10", "198.51.100.20", 50000, 443),
            ("198.51.100.21", "192.0.2.11", 8443, 50001),
            ("192.0.2.12", "192.0.2.13", 50002, 22),
            ("198.51.100.22", "203.0.113.1", 50003, 80),
        ):
            self.insert_flow(*flow)

        rows = get_dead_connections_from_database(get_local_network_cidrs(self.config))

        self.assertEqual(
            {tuple(row[:5]) for row in rows},
            {
                ("192.0.2.10", "198.51.100.20", 0, 443, 6),
                ("192.0.2.11", "198.51.100.21", 0, 8443, 6),
                ("192.0.2.12", "192.0.2.13", 0, 22, 6),
            },
        )
        self.assertTrue(all(len(row) == 12 for row in rows))
        self.assertEqual(get_dead_connections_from_database(set()), [])

    def test_query_preserves_dead_connection_filters_in_both_directions(self):
        for incoming in (False, True):
            for packets, tags, reverse_packets, expected_count in (
                (2, "ExistingTag;", None, 0),
                (3, "ExistingTag;", 1, 0),
                (3, "ExistingTag;", 0, 1),
                (3, "IgnoreList;", None, 1),
                (3, "IgnoreList_AllowSourceOutbound;", None, 1),
                (3, "DeadConnectionDetection;", None, 0),
            ):
                with self.subTest(
                    incoming=incoming,
                    packets=packets,
                    tags=tags,
                    reverse_packets=reverse_packets,
                ):
                    self.conn.execute("DELETE FROM allflows")
                    src, dst = "192.0.2.10", "198.51.100.20"
                    src_port, dst_port = 33920, 443
                    if incoming:
                        src, dst = dst, src
                        src_port, dst_port = dst_port, src_port
                    self.insert_flow(src, dst, src_port, dst_port)
                    self.conn.execute(
                        "UPDATE allflows SET packets = ?, tags = ?", (packets, tags)
                    )
                    if reverse_packets is not None:
                        self.insert_flow(dst, src, dst_port, src_port)
                        self.conn.execute(
                            "UPDATE allflows SET packets = ? WHERE src_ip = ?",
                            (reverse_packets, dst),
                        )

                    rows = get_dead_connections_from_database(
                        get_local_network_cidrs(self.config)
                    )

                    self.assertEqual(len(rows), expected_count)

    def test_query_reuses_ip_checks_without_caching_across_config_changes(self):
        for port in range(50000, 50100):
            self.insert_flow("192.0.2.10", "198.51.100.20", port, 443)

        with patch(
            "src.database.allflows.is_ip_in_range", wraps=is_ip_in_range
        ) as check_ip:
            rows = get_dead_connections_from_database({"192.0.2.0/24"})

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][5], 300)
            self.assertGreater(check_ip.call_count, 0)
            self.assertLessEqual(check_ip.call_count, 2)

            check_ip.reset_mock()
            rows = get_dead_connections_from_database({"198.51.100.0/24"})

            self.assertEqual(rows, [])
            self.assertGreater(check_ip.call_count, 0)
            self.assertLessEqual(check_ip.call_count, 2)

    def test_normalized_four_tuple_merges_ports_and_tags_all_members(self):
        local, peer = "192.0.2.10", "198.51.100.20"
        self.insert_flow(local, peer, 33920, 443)
        self.insert_flow(peer, local, 443, 33921)
        self.conn.execute(
            "UPDATE allflows SET tags = 'IgnoreList_AllowSourceOutbound;' "
            "WHERE src_ip = ?",
            (peer,),
        )
        self.conn.execute(
            "UPDATE allflows SET packets = CASE WHEN src_ip = ? THEN 2 ELSE 1 END",
            (local,),
        )
        self.insert_flow(local, peer, 80, 443)
        self.insert_flow(peer, local, 8443, 443)
        self.insert_flow(local, peer, 443, 443)
        self.insert_flow(local, peer, 33922, 443)
        self.conn.execute("UPDATE allflows SET protocol = 17 WHERE src_port = 33922")

        rows = get_dead_connections_from_database(get_local_network_cidrs(self.config))

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:7], (local, peer, 0, 443, 6, 3, 600))
        self.assertEqual(rows[0][10], 2)

        detect_dead_connections(self.config)
        detect_dead_connections(self.config)

        alerts = self.conn.execute("SELECT id, flow, times_seen FROM alerts").fetchall()
        self.assertEqual(len(alerts), 1)
        identifier, flow, times_seen = alerts[0]
        self.assertEqual(identifier, f"{local}_{peer}_6_443_DeadConnection")
        self.assertEqual(json.loads(flow)[:7], [local, peer, 0, 443, 6, 3, 600])
        self.assertEqual(times_seen, 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT src_ip, src_port, tags FROM allflows "
                "WHERE tags LIKE '%DeadConnectionDetection%' ORDER BY src_ip"
            ).fetchall(),
            [
                (local, 33920, "ExistingTag;DeadConnectionDetection;"),
                (peer, 443, "IgnoreList_AllowSourceOutbound;DeadConnectionDetection;"),
            ],
        )
        for provider in self.providers:
            provider.assert_called_once()

    def test_return_traffic_on_any_member_excludes_the_whole_normalized_group(self):
        local, peer = "192.0.2.10", "198.51.100.20"
        self.insert_flow(local, peer, 33920, 443)
        self.insert_flow(peer, local, 443, 33921)
        self.insert_flow(local, peer, 33922, 443)
        self.insert_flow(peer, local, 443, 33922)
        self.conn.execute(
            "UPDATE allflows SET packets = 1, tags = 'DeadConnectionDetection;' "
            "WHERE src_ip = ? AND dst_port = 33922",
            (peer,),
        )

        rows = get_dead_connections_from_database(get_local_network_cidrs(self.config))
        detect_dead_connections(self.config)

        self.assertEqual(rows, [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0
        )
        for provider in self.providers:
            provider.assert_not_called()


if __name__ == "__main__":
    unittest.main()
