import configparser
import ipaddress
import json
import multiprocessing
import os
import socket
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from queue import Queue
from unittest.mock import Mock, patch

import pytz
from bottle import Bottle
from test_ipfix import (
    IPV4_FIELDS,
    IPV6_FIELDS,
    make_message,
    make_netcontrol_message,
    make_netcontrol_record,
    make_netflow_packet,
    make_record,
    make_set,
    make_template,
)

from src import const
from src.database.configuration import get_config_settings, update_flow_metrics
from src.database.explore import bulk_populate_master_flow_view, get_flows_for_ip
from src.database.geolocation import (
    get_all_geolocations,
    get_country_by_ip_int,
    insert_geolocation,
)
from src.database.ignorelist import (
    get_ignorelist,
    initialize_ignorelist_database,
    update_ignorelist_activity,
)
from src.database.ipasn import get_asn_for_ip, insert_asn_records_batch
from src.database.newflows import get_new_flows
from src.database.reputation import get_all_reputation_records, insert_reputation
from src.database.senderstats import (
    delete_aged_sender_stats,
    get_sender_stats,
    get_sender_stats_hour,
    update_sender_stats,
)
from src.detect.detect_geolocation_flows import detect_geolocation_flows
from src.detect.detect_reputation_flows import detect_reputation_flows
from src.integrations import geolocation, ipasn, reputation
from src.processes import ipfix as ipfix_process
from src.processes.watchdog import required_processes
from src.routers.explore import setup_explore_routes
from src.routers.senderstats import setup_senderstats_routes
from src.utils import flow_collector
from src.utils.detections import process_data
from src.utils.flow_collector import (
    collect_flow_packets,
    drain_flow_packets,
    process_flow_batch,
    process_flow_packets,
    run_flow_collector,
)
from src.utils.ipfix import IPFIXDecoder
from src.utils.netflow import parse_netflow_v5_packet
from src.utils.tags import apply_tags


def run_test_collector(
    mapping, port, source, stop_event, ready, listen_address="127.0.0.1"
):
    def report_bound_port(listener, *args):
        ready.put((source, listener.getsockname()[1]))
        collect_flow_packets(listener, *args)

    parser = (
        IPFIXDecoder().parse_packet if source == "ipfix" else parse_netflow_v5_packet
    )
    with patch.dict(const.TABLE_DB_MAP, mapping), patch(
        "src.utils.locallogging.get_config_settings_detached", return_value={}
    ), patch("src.utils.locallogging.SITE", "TEST"), patch(
        "src.utils.locallogging.insert_action_detached"
    ), patch(
        "src.utils.flow_collector.log_info"
    ), patch(
        "src.utils.flow_collector.collect_flow_packets", side_effect=report_bound_port
    ):
        run_flow_collector(
            listen_address, port, parser, source, source, stop_event=stop_event
        )


class FlowCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.mapping = {
            table: os.path.join(self.temp.name, f"{table}.db")
            for table in const.TABLE_DB_MAP
        }
        patcher = patch.dict(const.TABLE_DB_MAP, self.mapping)
        patcher.start()
        self.addCleanup(patcher.stop)
        for target, kwargs in (
            ("src.utils.locallogging.SITE", {"new": "TEST"}),
            ("src.utils.locallogging.insert_action_detached", {}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch(
            "src.utils.locallogging.get_config_settings_detached", return_value={}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        schemas = {
            "configuration": const.CONST_CREATE_CONFIG_SQL,
            "newflows": const.CONST_CREATE_NEWFLOWS_SQL,
            "allflows": const.CONST_CREATE_ALLFLOWS_SQL,
            "localhosts": const.CONST_CREATE_LOCALHOSTS_SQL,
            "trafficstats": const.CONST_CREATE_TRAFFICSTATS_SQL,
            "senderstats": const.CONST_CREATE_SENDERSTATS_SQL,
            "ignorelist": const.CONST_CREATE_IGNORELIST_SQL,
            "geolocation": const.CONST_CREATE_GEOLOCATION_SQL,
            "ipasn": const.CONST_CREATE_IPASN_SQL,
            "explore": const.CONST_CREATE_EXPLORE_SQL,
            "dnskeyvalue": const.CONST_CREATE_DNSKEYVALUE_SQL,
            "reputationlist": const.CONST_CREATE_REPUTATIONLIST_SQL,
            "dbperformance": const.CONST_CREATE_DBPERFORMANCE_SQL,
        }
        for table, schema in schemas.items():
            with closing(sqlite3.connect(self.mapping[table])) as conn, conn:
                conn.executescript(schema)
                conn.execute("PRAGMA journal_mode=WAL")
        # dnskeyvalue and explore normally share a database.
        with closing(sqlite3.connect(self.mapping["dnskeyvalue"])) as conn, conn:
            conn.executescript(const.CONST_CREATE_DNSKEYVALUE_SQL)
        self.config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.168.1.0/24", "router": "192.168.1.1"},
                    {"cidr": "2001:db8::/64", "ip_version": 6, "router": "2001:db8::1"},
                ]
            ),
            "TagEntries": "[]",
            "CollectorProcessingInterval": 1,
            "WriteNewFlowsToCsv": 0,
            "ScheduleProcessor": 1,
            "CleanNewFlows": 1,
            "LocalFlowsDetection": 1,
            "StartIpfixCollector": 1,
            "CollectorInitialized": 1,
            "AlertOnCustomTags": 1,
        }
        with closing(sqlite3.connect(self.mapping["configuration"])) as conn, conn:
            conn.executemany(
                "INSERT INTO configuration (key, value) VALUES (?, ?)",
                self.config.items(),
            )

    def query(self, table, sql, params=()):
        with closing(sqlite3.connect(self.mapping[table])) as conn:
            return conn.execute(sql, params).fetchall()

    def ingest(self, source, src=None, dst=None, ignorelist=()):
        if source == "netflow":
            packet = make_netflow_packet(src or "192.168.1.10", dst or "8.8.8.8")
            parser = parse_netflow_v5_packet
        else:
            src, dst = src or "192.168.1.10", dst or "8.8.8.8"
            fields = IPV6_FIELDS if ":" in src else IPV4_FIELDS
            packet = make_message(
                make_template(fields), make_set(256, make_record(src, dst))
            )
            parser = IPFIXDecoder().parse_packet
        process_flow_batch(
            [(packet, ("192.0.2.1", 12345))],
            parser,
            source,
            source,
            self.config,
            ignorelist,
        )

    def test_both_collectors_upsert_the_same_flow_without_overwriting_metrics(self):
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.executescript(
                """
                DROP TABLE ignorelist;
                CREATE TABLE ignorelist (
                    ignorelist_id TEXT PRIMARY KEY, ignorelist_src_ip TEXT,
                    ignorelist_dst_ip TEXT, ignorelist_dst_port INTEGER,
                    ignorelist_protocol INTEGER, ignorelist_insert_date TEXT,
                    ignorelist_enabled INTEGER DEFAULT 1,
                    ignorelist_description TEXT, ignorelist_added TEXT
                );
                """
            )
        initialize_ignorelist_database()
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol) "
                "VALUES ('rule', '*', '*', '*', '*')"
            )
        rules = get_ignorelist()

        def ingest_matching(source):
            self.ingest(source, ignorelist=rules)

        with ThreadPoolExecutor(max_workers=2) as executor:
            list(executor.map(ingest_matching, ("netflow", "ipfix")))
        self.assertEqual(
            self.query(
                "ignorelist", "SELECT times_seen, packets, bytes FROM ignorelist"
            ),
            [(2, 5, 500)],
        )
        rows = get_new_flows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0][5], rows[0][6], rows[0][10]), (5, 500, 2))
        metrics = get_config_settings()
        self.assertEqual(
            (metrics["TotalPackets"], metrics["TotalFlows"], metrics["TotalBytes"]),
            (5, 2, 500),
        )
        self.assertEqual(
            (metrics["LastPackets"], metrics["LastFlows"], metrics["LastBytes"]),
            (5, 2, 500),
        )
        last_seen = metrics["LastFlowSeen"]
        self.assertTrue(update_flow_metrics(0, 0, 0, source="ipfix"))
        metrics = get_config_settings()
        self.assertEqual(
            (metrics["LastPackets"], metrics["LastFlows"], metrics["LastBytes"]),
            (2, 1, 200),
        )
        self.assertEqual(metrics["LastFlowSeen"], last_seen)
        self.assertEqual(metrics["TotalPackets"], 5)
        self.assertEqual(
            self.query(
                "senderstats",
                "SELECT sender_ip, collector, packet_count, flow_count, error_count "
                "FROM senderstats ORDER BY collector",
            ),
            [("192.0.2.1", "ipfix", 1, 1, 0), ("192.0.2.1", "netflow", 1, 1, 0)],
        )

    def test_atomic_metrics_with_concurrent_updates(self):
        def update(source):
            return [update_flow_metrics(2, 1, 200, source=source) for _ in range(20)]

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(update, ("netflow", "ipfix")))
        self.assertTrue(all(all(result) for result in results))
        metrics = get_config_settings()
        self.assertEqual(
            (metrics["TotalPackets"], metrics["TotalFlows"], metrics["TotalBytes"]),
            (80, 40, 8000),
        )

    def assert_failed_batch_is_retried(self, failure_target, fail_on_call):
        import src.utils.flow_collector as collector

        packet_queue = Queue()
        received_at = time.time()
        for index in range(2):
            packet_queue.put(
                (
                    make_netflow_packet(dst=f"8.8.8.{index + 1}"),
                    ("192.0.2.1", 12345 + index),
                    received_at + index,
                )
            )
        original = getattr(collector, failure_target)
        calls = 0

        def fail_once(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == fail_on_call:
                raise sqlite3.OperationalError("temporary database failure")
            return original(*args, **kwargs)

        stop = Mock()
        stop.is_set.side_effect = [False, False, True]
        config = dict(self.config, WriteNewFlowsToCsv=1)
        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=config
        ), patch(
            f"src.utils.flow_collector.{failure_target}", side_effect=fail_once
        ), patch(
            "src.utils.flow_collector.write_new_flow_to_csv"
        ) as csv:
            process_flow_packets(
                packet_queue, parse_netflow_v5_packet, "NetFlow v5", "netflow", stop
            )
        self.assertEqual(csv.call_count, 2)
        self.assertTrue(packet_queue.empty())
        self.assertEqual(
            self.query(
                "newflows", "SELECT packets, times_seen FROM newflows ORDER BY dst_ip"
            ),
            [(2, 1), (2, 1)],
        )
        self.assertEqual(
            self.query(
                "senderstats",
                "SELECT SUM(packet_count), SUM(flow_count) FROM senderstats",
            ),
            [(2, 2)],
        )
        self.assertEqual(get_config_settings()["TotalFlows"], 2)
        self.assertEqual(
            self.query("newflows", "SELECT last_seen FROM newflows ORDER BY dst_ip"),
            [
                (
                    datetime.fromtimestamp(received_at + index).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                )
                for index in range(2)
            ],
        )

    def test_failed_probe_lookup_retains_entire_batch(self):
        self.assert_failed_batch_is_retried("identify_probes", 2)

    def test_failed_flow_write_retries_without_duplicate_statistics_or_csv(self):
        self.assert_failed_batch_is_retried("update_new_flows", 1)

    def test_failed_flow_transaction_rolls_back_rule_counters_before_retry(self):
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol) "
                "VALUES ('rule', '*', '*', '*', '*')"
            )
        with closing(sqlite3.connect(self.mapping["newflows"])) as conn, conn:
            conn.execute(
                "CREATE TRIGGER fail_second_flow BEFORE INSERT ON newflows "
                "WHEN NEW.dst_ip = '8.8.8.2' "
                "BEGIN SELECT RAISE(ABORT, 'temporary write failure'); END"
            )
        packets = [
            (
                make_netflow_packet(dst=f"8.8.8.{index}"),
                ("192.0.2.1", 12345),
                time.time(),
            )
            for index in (1, 2)
        ]
        rules = get_ignorelist()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "temporary write failure"):
            process_flow_batch(
                packets,
                parse_netflow_v5_packet,
                "NetFlow v5",
                "netflow",
                self.config,
                rules,
            )
        self.assertEqual(self.query("newflows", "SELECT * FROM newflows"), [])
        self.assertEqual(
            self.query(
                "ignorelist",
                "SELECT first_seen, last_seen, times_seen, packets, bytes FROM ignorelist",
            ),
            [(None, None, 0, 0, 0)],
        )
        with closing(sqlite3.connect(self.mapping["newflows"])) as conn, conn:
            conn.execute("DROP TRIGGER fail_second_flow")
        process_flow_batch(
            packets,
            parse_netflow_v5_packet,
            "NetFlow v5",
            "netflow",
            self.config,
            rules,
        )
        self.assertEqual(
            self.query(
                "ignorelist", "SELECT times_seen, packets, bytes FROM ignorelist"
            ),
            [(2, 4, 400)],
        )
        self.assertEqual(
            self.query("newflows", "SELECT packets, times_seen FROM newflows"),
            [(2, 1), (2, 1)],
        )

    def test_post_commit_metric_error_does_not_replay_persisted_flows(self):
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol) "
                "VALUES ('rule', '*', '*', '*', '*')"
            )
        packet_queue = Queue()
        packet_queue.put((make_netflow_packet(), ("192.0.2.1", 12345), time.time()))
        stop = Mock()
        stop.is_set.side_effect = [False, False, True]
        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=self.config
        ), patch(
            "src.utils.flow_collector.update_flow_metrics",
            side_effect=[sqlite3.OperationalError("metrics unavailable"), True],
        ), patch(
            "src.utils.flow_collector.log_error"
        ) as error:
            process_flow_packets(
                packet_queue, parse_netflow_v5_packet, "NetFlow v5", "netflow", stop
            )
        self.assertEqual(error.call_count, 1)
        self.assertEqual(
            self.query("newflows", "SELECT packets, times_seen FROM newflows"), [(2, 1)]
        )
        self.assertEqual(
            self.query(
                "senderstats", "SELECT packet_count, flow_count FROM senderstats"
            ),
            [(1, 1)],
        )
        self.assertEqual(
            self.query(
                "ignorelist", "SELECT times_seen, packets, bytes FROM ignorelist"
            ),
            [(1, 2, 200)],
        )

    def test_wildcard_ignorelist_protocol_does_not_discard_flow(self):
        process_flow_batch(
            [(make_netflow_packet(), ("192.0.2.1", 12345), time.time())],
            parse_netflow_v5_packet,
            "NetFlow v5",
            "netflow",
            self.config,
            [("wildcard", "*", "*", "*", "*")],
        )
        self.assertEqual(
            self.query("newflows", "SELECT tags FROM newflows"),
            [("IgnoreList;IgnoreList_wildcard;",)],
        )

    def test_both_collectors_batch_activity_for_all_overlapping_rules(self):
        for source in ("netflow", "ipfix"):
            with self.subTest(source=source):
                rules = [
                    ("broad", "*", "*", "*", "*", 1),
                    ("exact", "192.168.1.10", "8.8.8.8", 443, 6, 1),
                    ("unmatched", "*", "8.8.4.4", "*", "*", 1),
                    ("disabled", "*", "*", "*", "*", 0),
                ]
                with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
                    conn.execute("DELETE FROM ignorelist")
                    conn.executemany(
                        "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                        "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol, "
                        "ignorelist_enabled) VALUES (?, ?, ?, ?, ?, ?)",
                        rules,
                    )
                revision = self.query(
                    "ignorelist", "SELECT token FROM ignorelist_revision"
                )
                if source == "netflow":
                    packet = make_netflow_packet()
                    parser = parse_netflow_v5_packet
                else:
                    packet = make_message(
                        make_template(IPV4_FIELDS), make_set(256, make_record())
                    )
                    parser = IPFIXDecoder().parse_packet
                received_at = time.time()
                with patch(
                    "src.database.newflows.update_ignorelist_activity",
                    wraps=update_ignorelist_activity,
                ) as update_activity:
                    process_flow_batch(
                        [
                            (packet, ("192.0.2.1", 12345), received_at + 60),
                            (packet, ("192.0.2.1", 12345), received_at),
                        ],
                        parser,
                        source,
                        source,
                        self.config,
                        get_ignorelist(),
                    )
                first, last = [
                    datetime.fromtimestamp(received_at + offset).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    for offset in (0, 60)
                ]
                count_packets, count_bytes = (
                    (4, 400) if source == "netflow" else (6, 600)
                )
                update_activity.assert_called_once()
                self.assertEqual(
                    update_activity.call_args.args[0],
                    {
                        "broad": (first, last, 2, count_packets, count_bytes),
                        "exact": (first, last, 2, count_packets, count_bytes),
                    },
                )
                self.assertEqual(
                    self.query(
                        "ignorelist",
                        "SELECT ignorelist_id, first_seen, last_seen, times_seen, "
                        "packets, bytes FROM ignorelist "
                        "ORDER BY ignorelist_id",
                    ),
                    [
                        ("broad", first, last, 2, count_packets, count_bytes),
                        ("disabled", None, None, 0, 0, 0),
                        ("exact", first, last, 2, count_packets, count_bytes),
                        ("unmatched", None, None, 0, 0, 0),
                    ],
                )
                self.assertEqual(
                    self.query("ignorelist", "SELECT token FROM ignorelist_revision"),
                    revision,
                )

    def test_rule_counters_include_forward_and_reply_records(self):
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol) "
                "VALUES ('rule', '192.168.1.10', '8.8.8.8', 443, 6)"
            )
        exporter = ("192.0.2.1", 12345)
        received_at = time.time()
        forward = parse_netflow_v5_packet(make_netflow_packet(), exporter, received_at)[
            0
        ]
        reply = dict(
            forward,
            src_ip=forward["dst_ip"],
            dst_ip=forward["src_ip"],
            src_port=forward["dst_port"],
            dst_port=forward["src_port"],
            packets=3,
            bytes=300,
        )
        process_flow_batch(
            [(b"", exporter, received_at)],
            lambda *args: [forward, reply],
            "NetFlow v5",
            "netflow",
            self.config,
            get_ignorelist(),
        )
        self.assertEqual(
            self.query(
                "ignorelist", "SELECT times_seen, packets, bytes FROM ignorelist"
            ),
            [(2, 5, 500)],
        )

    def test_synthetic_matches_do_not_refresh_ignorelist_activity(self):
        with closing(sqlite3.connect(self.mapping["ignorelist"])) as conn, conn:
            conn.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_src_ip, "
                "ignorelist_dst_ip, ignorelist_dst_port, ignorelist_protocol) "
                "VALUES ('rule', '*', '*', '*', '*')"
            )
        with patch(
            "src.utils.flow_collector.identify_probes",
            return_value=[("probe", int(time.time()) // 3600, False)],
        ):
            process_flow_batch(
                [(make_netflow_packet(), ("192.0.2.1", 12345), time.time())],
                parse_netflow_v5_packet,
                "NetFlow v5",
                "netflow",
                self.config,
                get_ignorelist(),
            )
        self.assertEqual(
            self.query(
                "ignorelist",
                "SELECT first_seen, last_seen, times_seen, packets, bytes FROM ignorelist",
            ),
            [(None, None, 0, 0, 0)],
        )

    def test_collector_queue_overflow_drops_new_datagrams_and_reports_metric(self):
        packet_queue = Queue(maxsize=2)
        listener = Mock()
        results = [
            (make_netflow_packet(dst="8.8.8.1"), ("192.0.2.1", 12345)),
            (make_netflow_packet(dst="8.8.8.2"), ("192.0.2.1", 12345)),
            (make_netflow_packet(dst="8.8.8.3"), ("192.0.2.1", 12345)),
            socket.timeout(),
        ]
        stop = threading.Event()

        def receive(*args):
            result = results.pop(0)
            if isinstance(result, Exception):
                stop.set()
                raise result
            if listener.recvfrom.side_effect:
                return result
            stop.set()
            return result

        with patch.object(listener, "recvfrom", side_effect=receive), patch(
            "src.utils.flow_collector._enable_socket_drop_monitoring",
            return_value=False,
        ), patch("src.utils.flow_collector.log_error") as error:
            collect_flow_packets(listener, packet_queue, stop, "NetFlow v5", Mock())

        self.assertEqual(packet_queue.qsize(), 2)
        self.assertEqual(
            flow_collector.get_collector_drop_metrics("NetFlow v5"),
            1,
        )
        self.assertIn("backlog full; dropped 1", error.call_args.args[1])

    def test_socket_overflow_reports_counter_deltas_as_errors(self):
        listener = Mock()
        stop = threading.Event()
        addr = ("192.0.2.1", 12345)
        option = getattr(socket, "SO_RXQ_OVFL", 40)
        results = [
            (b"one", [(socket.SOL_SOCKET, option, struct.pack("=I", 2))], 0, addr),
            (b"two", [(socket.SOL_SOCKET, option, struct.pack("=I", 2))], 0, addr),
            (b"three", [(socket.SOL_SOCKET, option, struct.pack("=I", 5))], 0, addr),
        ]

        def receive(*args):
            if results:
                return results.pop(0)
            stop.set()
            raise socket.timeout()

        with patch.object(listener, "recvmsg", side_effect=receive), patch(
            "src.utils.flow_collector._enable_socket_drop_monitoring", return_value=True
        ), patch.object(socket, "CMSG_SPACE", return_value=24, create=True), patch(
            "src.utils.flow_collector.log_error"
        ) as error:
            packet_queue = Queue()
            collect_flow_packets(listener, packet_queue, stop, "IPFIX", Mock())

        self.assertEqual(packet_queue.qsize(), 3)
        messages = [call.args[1] for call in error.call_args_list]
        self.assertTrue(all("socket receive buffer overflow" in m for m in messages))
        self.assertEqual(
            sum(int(message.split("dropped ")[1].split()[0]) for message in messages),
            5,
        )

    def test_drop_reporting_aggregates_and_flushes_on_shutdown(self):
        reported = threading.Event()
        reporter = flow_collector.CollectorDropReporter("IPFIX")
        with patch(
            "src.utils.flow_collector.log_error", side_effect=lambda *a: reported.set()
        ) as error:
            reporter.start()
            reporter.record("queue", 1)
            self.assertTrue(reported.wait(2))
            reporter.record("queue", 3)
            reporter.record("queue", 4)
            reporter.close()

        messages = [call.args[1] for call in error.call_args_list]
        self.assertEqual(len(messages), 2)
        self.assertIn("dropped 1", messages[0])
        self.assertIn("dropped 7", messages[1])

    def test_socket_drop_monitor_setup_failure_is_reported(self):
        listener = Mock()
        listener.setsockopt.side_effect = OSError("not supported")
        with patch.object(flow_collector.sys, "platform", "linux"), patch(
            "src.utils.flow_collector.log_error"
        ) as error:
            self.assertFalse(
                flow_collector._enable_socket_drop_monitoring(listener, "IPFIX")
            )
        self.assertIn(
            "Cannot monitor IPFIX socket drops: not supported", error.call_args.args[1]
        )

    def test_socket_drop_monitor_enables_linux_socket_option(self):
        listener = Mock()
        with patch.object(flow_collector.sys, "platform", "linux"):
            self.assertTrue(
                flow_collector._enable_socket_drop_monitoring(listener, "IPFIX")
            )
        listener.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, getattr(socket, "SO_RXQ_OVFL", 40), 1
        )

    def test_packets_arriving_during_batch_are_deferred_to_next_batch(self):
        packet_queue = Queue()
        packet_queue.put((make_netflow_packet(), ("192.0.2.1", 12345), time.time()))

        def parse_and_receive(*args):
            packet_queue.put(
                (make_netflow_packet(dst="8.8.4.4"), ("192.0.2.1", 12345), time.time())
            )
            return parse_netflow_v5_packet(*args)

        process_flow_batch(
            drain_flow_packets(packet_queue),
            parse_and_receive,
            "NetFlow v5",
            "netflow",
            self.config,
            [],
        )
        self.assertEqual(packet_queue.qsize(), 1)
        self.assertEqual(
            self.query("newflows", "SELECT dst_ip FROM newflows"), [("8.8.8.8",)]
        )

    def test_collector_drains_backlog_without_waiting_between_batches(self):
        packet_queue = Queue()
        for index in range(3):
            packet_queue.put((bytes([index]), ("192.0.2.1", 1), time.time()))
        stop = threading.Event()
        batches = []
        wait_counts = []

        def process(packets, *args):
            batches.append(packets)
            wait_counts.append(wait.call_count)
            if len(batches) == 3:
                stop.set()

        config = dict(
            self.config,
            CollectorProcessingInterval=60,
            CollectorBacklogMax=10,
            CollectorBatchSize=1,
        )
        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=config
        ), patch("src.utils.flow_collector.get_ignorelist", return_value=[]), patch(
            "src.utils.flow_collector.process_flow_batch", side_effect=process
        ), patch.object(
            stop, "wait", wraps=stop.wait
        ) as wait:
            process_flow_packets(packet_queue, Mock(), "IPFIX", "ipfix", stop)

        self.assertEqual(
            [batch[0][0] for batch in batches], [b"\x00", b"\x01", b"\x02"]
        )
        self.assertEqual(wait_counts, [0, 0, 0])

    def test_full_batch_wakes_idle_collector_before_interval(self):
        packet_queue = Queue()
        stop = threading.Event()
        idle = threading.Event()
        processed = threading.Event()
        batches = []

        def process(packets, *args):
            batches.append(packets)
            if packets:
                processed.set()
            else:
                idle.set()

        config = dict(
            self.config,
            CollectorProcessingInterval=60,
            CollectorBacklogMax=10,
            CollectorBatchSize=2,
        )
        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=config
        ), patch("src.utils.flow_collector.get_ignorelist", return_value=[]), patch(
            "src.utils.flow_collector.process_flow_batch", side_effect=process
        ):
            worker = threading.Thread(
                target=process_flow_packets,
                args=(packet_queue, Mock(), "IPFIX", "ipfix", stop),
            )
            worker.start()
            try:
                self.assertTrue(idle.wait(2))
                packet_queue.put((b"a", ("192.0.2.1", 1), time.time()))
                packet_queue.put((b"b", ("192.0.2.1", 1), time.time()))
                self.assertTrue(processed.wait(2))
            finally:
                stop.set()
                worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
        self.assertEqual([packet[0] for packet in batches[-1]], [b"a", b"b"])

    def test_partial_backlog_is_processed_without_waiting_full_interval(self):
        packet_queue = Queue()
        for value in (b"a", b"b", b"c"):
            packet_queue.put((value, ("192.0.2.1", 1), time.time()))
        stop = threading.Event()
        processed = threading.Event()
        batches = []

        def process(packets, *args):
            batches.append(packets)
            if len(batches) == 2:
                processed.set()

        config = dict(
            self.config,
            CollectorProcessingInterval=60,
            CollectorBacklogMax=10,
            CollectorBatchSize=2,
        )
        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=config
        ), patch("src.utils.flow_collector.get_ignorelist", return_value=[]), patch(
            "src.utils.flow_collector.process_flow_batch", side_effect=process
        ):
            worker = threading.Thread(
                target=process_flow_packets,
                args=(packet_queue, Mock(), "IPFIX", "ipfix", stop),
            )
            worker.start()
            try:
                self.assertTrue(processed.wait(2))
            finally:
                stop.set()
                worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
        self.assertEqual(
            [[packet[0] for packet in batch] for batch in batches],
            [[b"a", b"b"], [b"c"]],
        )

    def test_metric_failure_rolls_back_and_logs(self):
        with closing(sqlite3.connect(self.mapping["configuration"])) as conn, conn:
            conn.execute(
                "INSERT INTO configuration (key, value) VALUES ('TotalPackets', 'invalid')"
            )
        with patch("src.database.configuration.log_error") as error:
            self.assertFalse(update_flow_metrics(1, 1, 10, source="ipfix"))
        error.assert_called_once()
        self.assertNotIn("TotalFlows", get_config_settings())

    def test_bad_datagram_does_not_drop_subsequent_good_datagrams(self):
        packet = make_message(make_template(IPV4_FIELDS), make_set(256, make_record()))
        decoder = IPFIXDecoder()
        with patch("src.utils.flow_collector.log_warn") as error:
            process_flow_batch(
                [(b"bad", ("192.0.2.1", 1)), (packet, ("192.0.2.1", 1))],
                decoder.parse_packet,
                "IPFIX",
                "ipfix",
                self.config,
                [],
            )
        error.assert_called_once()
        self.assertEqual(len(get_new_flows()), 1)
        self.assertEqual(
            self.query(
                "senderstats",
                "SELECT packet_count, flow_count, error_count FROM senderstats",
            ),
            [(1, 1, 1)],
        )

    def test_ipfix_sequence_gap_is_warned_during_batch_ingestion(self):
        exporter = ("192.0.2.1", 12345)
        first = make_message(
            make_template(IPV4_FIELDS), make_set(256, make_record()), sequence=100
        )
        second = make_message(make_set(256, make_record()), sequence=102)
        with patch("src.utils.ipfix.log_warn") as warning:
            process_flow_batch(
                [(first, exporter), (second, exporter)],
                IPFIXDecoder().parse_packet,
                "IPFIX",
                "ipfix",
                self.config,
                [],
            )
        warning.assert_called_once()
        self.assertIn("possibly missing 1 data record(s)", warning.call_args.args[1])
        self.assertEqual(
            self.query("newflows", "SELECT packets, times_seen FROM newflows"), [(6, 2)]
        )

    def test_sender_statistics_use_arrival_hour_and_exporter_ip_not_flow_source(self):
        hour = get_sender_stats_hour(time.time())
        template = make_message(make_template(IPV4_FIELDS))
        flows = make_message(make_set(256, make_record() * 2))
        decoder = IPFIXDecoder()
        with patch("src.database.senderstats.time.time", return_value=hour + 60):
            process_flow_batch(
                [
                    (template, ("10.0.20.4", 1), hour - 1),
                    (flows, ("10.0.20.4", 1), hour),
                    (template, ("10.0.20.4", 2), hour + 1),
                    (flows, ("10.0.20.4", 2), hour + 2),
                    (template, ("10.0.20.0", 1), hour + 3),
                    (flows, ("10.0.20.0", 1), hour + 4),
                ],
                decoder.parse_packet,
                "IPFIX",
                "ipfix",
                self.config,
                [],
            )
        self.assertEqual(
            self.query(
                "senderstats",
                "SELECT sender_ip, timestamp, packet_count, flow_count, error_count "
                "FROM senderstats ORDER BY sender_ip, timestamp",
            ),
            [
                ("10.0.20.0", hour, 2, 2, 0),
                ("10.0.20.4", hour - 3600, 1, 0, 0),
                ("10.0.20.4", hour, 3, 4, 0),
            ],
        )

    def test_sender_database_failure_is_logged_without_dropping_flows(self):
        with patch("src.database.senderstats.connect_to_db", return_value=None), patch(
            "src.utils.flow_collector.log_error"
        ) as error:
            self.ingest("netflow")
        self.assertEqual(len(get_new_flows()), 1)
        error.assert_called_once()

    def test_sender_retention_keeps_exactly_100_hours_and_purges_idle_data(self):
        hour = get_sender_stats_hour(time.time())
        stats = {
            ("10.0.20.4", hour - i * 3600): {
                "packet_count": 1,
                "flow_count": 2,
                "error_count": 0,
            }
            for i in range(101)
        }
        with patch("src.database.senderstats.time.time", return_value=hour):
            update_sender_stats(stats, "netflow")
            self.assertEqual(
                self.query(
                    "senderstats",
                    "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM senderstats",
                ),
                [(100, hour - 99 * 3600, hour)],
            )
            update_sender_stats(
                {("10.0.20.4", hour): stats[("10.0.20.4", hour)]}, "netflow"
            )
        with patch("src.database.senderstats.time.time", return_value=hour + 3600):
            # An expired queued datagram must not recreate an old bucket.
            update_sender_stats(
                {("10.0.20.4", hour - 100 * 3600): stats[("10.0.20.4", hour)]},
                "netflow",
            )
            self.assertEqual(len(get_sender_stats()["stats"]), 99)
            self.assertEqual(
                self.query(
                    "senderstats",
                    "SELECT packet_count, flow_count FROM senderstats WHERE timestamp = ?",
                    (hour,),
                ),
                [(2, 4)],
            )
        with patch(
            "src.database.senderstats.time.time", return_value=hour + 100 * 3600
        ):
            self.assertEqual(get_sender_stats(), {"stats": []})
            self.assertEqual(
                self.query("senderstats", "SELECT COUNT(*) FROM senderstats"), [(0,)]
            )
        with patch("src.database.senderstats.time.time", return_value=hour):
            update_sender_stats(
                {("10.0.20.4", hour): stats[("10.0.20.4", hour)]}, "netflow"
            )
        with patch(
            "src.database.senderstats.time.time", return_value=hour + 100 * 3600
        ):
            delete_aged_sender_stats()
        self.assertEqual(
            self.query("senderstats", "SELECT COUNT(*) FROM senderstats"), [(0,)]
        )

    def sender_api_get(self, query=""):
        app = Bottle()
        setup_senderstats_routes(app)
        statuses = []
        body = b"".join(
            app(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/api/senderstats",
                    "QUERY_STRING": query,
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(),
                    "wsgi.errors": BytesIO(),
                },
                lambda status, headers, exc_info=None: statuses.append(status),
            )
        )
        return int(statuses[0].split()[0]), json.loads(body)

    def test_sender_api_shape_filters_and_sparse_error_only_hours(self):
        hour = get_sender_stats_hour(time.time())
        with patch("src.database.senderstats.time.time", return_value=hour):
            update_sender_stats(
                {
                    ("10.0.20.4", hour): {
                        "packet_count": 2,
                        "flow_count": 5,
                        "error_count": 1,
                    },
                    ("2001:db8::4", hour - 7200): {
                        "packet_count": 0,
                        "flow_count": 0,
                        "error_count": 1,
                    },
                },
                "ipfix",
            )
            update_sender_stats(
                {
                    ("10.0.20.4", hour): {
                        "packet_count": 1,
                        "flow_count": 3,
                        "error_count": 0,
                    },
                },
                "netflow",
            )
            status, body = self.sender_api_get()
            self.assertEqual(status, 200)
            self.assertEqual(len(body["stats"]), 3)
            self.assertEqual(
                body["stats"][0],
                {
                    "sender_ip": "10.0.20.4",
                    "collector": "ipfix",
                    "timestamp": datetime.fromtimestamp(hour)
                    .astimezone()
                    .isoformat(timespec="seconds"),
                    "packet_count": 2,
                    "flow_count": 5,
                    "error_count": 1,
                },
            )
            self.assertEqual(len(self.sender_api_get("collector=ipfix")[1]["stats"]), 2)
            self.assertEqual(
                len(self.sender_api_get("sender_ip=10.0.20.4")[1]["stats"]), 2
            )
            self.assertEqual(
                self.sender_api_get("sender_ip=2001:0db8::4&collector=ipfix")[1][
                    "stats"
                ],
                [body["stats"][-1]],
            )
            self.assertEqual(
                self.sender_api_get("sender_ip=10.0.20.0")[1], {"stats": []}
            )

    def test_sender_api_invalid_queries_and_database_errors(self):
        for query in ("sender_ip=bad", "sender_ip=", "collector=", "collector=v9"):
            with self.subTest(query=query), patch(
                "src.routers.senderstats.get_sender_stats"
            ) as get_stats, patch("src.routers.senderstats.log_warn"):
                status, body = self.sender_api_get(query)
                self.assertEqual(status, 400)
                self.assertIn("error", body)
                get_stats.assert_not_called()
        with patch("src.database.senderstats.connect_to_db", return_value=None), patch(
            "src.routers.senderstats.log_error"
        ) as error:
            status, body = self.sender_api_get()
        self.assertEqual(status, 500)
        self.assertIn("error", body)
        error.assert_called_once()

    def test_sender_buckets_retention_and_api_use_container_timezone(self):
        packet = make_netflow_packet()
        for container_tz, received_time, expected_timestamp in (
            (
                timezone(timedelta(hours=9)),
                "2026-11-30T00:20:00+00:00",
                "2026-11-30T09:00:00+09:00",
            ),
            (
                timezone(timedelta(hours=5.5)),
                "2026-11-30T00:20:00+00:00",
                "2026-11-30T05:00:00+05:30",
            ),
            (
                pytz.timezone("America/New_York"),
                "2026-11-01T05:20:00+00:00",
                "2026-11-01T01:00:00-04:00",
            ),
            (
                pytz.timezone("America/New_York"),
                "2026-11-01T06:20:00+00:00",
                "2026-11-01T01:00:00-05:00",
            ),
        ):
            received_at = datetime.fromisoformat(received_time).timestamp()

            def local_datetime(timestamp):
                local = datetime.fromtimestamp(timestamp, container_tz)
                return Mock(wraps=local, astimezone=Mock(return_value=local))

            with self.subTest(timestamp=expected_timestamp), patch(
                "src.database.senderstats.datetime"
            ) as clock, patch(
                "src.database.senderstats.time.time", return_value=received_at
            ):
                clock.fromtimestamp.side_effect = local_datetime
                hour = get_sender_stats_hour(received_at)
                self.assertEqual(
                    hour, datetime.fromisoformat(expected_timestamp).timestamp()
                )
                cutoff = hour - 99 * 3600
                with closing(
                    sqlite3.connect(self.mapping["senderstats"])
                ) as conn, conn:
                    conn.execute("DELETE FROM senderstats")
                    conn.executemany(
                        "INSERT INTO senderstats (sender_ip, collector, timestamp) VALUES (?, 'netflow', ?)",
                        [("10.0.20.4", cutoff), ("10.0.20.4", cutoff - 3600)],
                    )
                process_flow_batch(
                    [(packet, ("10.0.20.4", 1), received_at)],
                    parse_netflow_v5_packet,
                    "NetFlow v5",
                    "netflow",
                    self.config,
                    [],
                )
                self.assertEqual(
                    self.query(
                        "senderstats",
                        "SELECT timestamp FROM senderstats ORDER BY timestamp",
                    ),
                    [(cutoff,), (hour,)],
                )
                status, body = self.sender_api_get()
                self.assertEqual(status, 200)
                self.assertEqual(body["stats"][0]["timestamp"], expected_timestamp)
                self.assertEqual(body["stats"][0]["packet_count"], 1)
                self.assertEqual(body["stats"][0]["flow_count"], 1)

    def test_netcontrol_export_times_and_receipt_survive_shared_storage_and_processing(
        self,
    ):
        start_ms, end_ms, received_at = 1700000000123, 1700000005456, 1700000060
        packet = make_netcontrol_message(
            [make_netcontrol_record(start_ms=start_ms, end_ms=end_ms)],
            [
                make_netcontrol_record(
                    "2001:db8::10", "2001:db8::20", start_ms=start_ms, end_ms=end_ms
                )
            ],
        )
        process_flow_batch(
            [(packet, ("192.0.2.1", 54321), received_at)],
            IPFIXDecoder().parse_packet,
            "IPFIX",
            "ipfix",
            self.config,
            [],
        )
        expected_start = (
            datetime.fromtimestamp(start_ms // 1000).strftime("%Y-%m-%d %H:%M:%S")
            + ".123"
        )
        expected_end = (
            datetime.fromtimestamp(end_ms // 1000).strftime("%Y-%m-%d %H:%M:%S")
            + ".456"
        )
        expected_receipt = datetime.fromtimestamp(received_at).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        rows = get_new_flows()
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(
                tuple(row[7:10]), (expected_start, expected_end, expected_receipt)
            )
            self.assertEqual((row[5], row[6]), (3, 300))
        with patch("src.detect.local_flows_detection.handle_alert"):
            process_data()
        self.assertEqual(
            self.query(
                "allflows", "SELECT flow_start, flow_end, last_seen FROM allflows"
            ),
            [(expected_start, expected_end, expected_receipt)] * 2,
        )
        self.assertEqual(get_config_settings()["TotalPackets"], 6)

    def test_reordered_segments_preserve_earliest_start_latest_end_and_arrival(self):
        decoder = IPFIXDecoder()
        for start_ms, end_ms, received_at in (
            (1700000005000, 1700000010000, 1700000060),
            (1700000001000, 1700000004000, 1700000061),
        ):
            process_flow_batch(
                [
                    (
                        make_netcontrol_message(
                            [make_netcontrol_record(start_ms=start_ms, end_ms=end_ms)]
                        ),
                        ("192.0.2.1", 1),
                        received_at,
                    )
                ],
                decoder.parse_packet,
                "IPFIX",
                "ipfix",
                self.config,
                [],
            )
        expected_start = (
            datetime.fromtimestamp(1700000001).strftime("%Y-%m-%d %H:%M:%S") + ".000"
        )
        expected_end = (
            datetime.fromtimestamp(1700000010).strftime("%Y-%m-%d %H:%M:%S") + ".000"
        )
        expected_receipt = datetime.fromtimestamp(1700000061).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        row = get_new_flows()[0]
        self.assertEqual(
            tuple(row[7:10]), (expected_start, expected_end, expected_receipt)
        )
        self.assertEqual((row[5], row[6], row[10]), (6, 600, 2))
        with patch("src.detect.local_flows_detection.handle_alert"):
            process_data()
        self.assertEqual(
            self.query(
                "allflows",
                "SELECT flow_start, flow_end, last_seen, times_seen FROM allflows",
            ),
            [(expected_start, expected_end, expected_receipt, 2)],
        )

    def test_ipv6_through_processing_statistics_explore_and_api(self):
        with closing(sqlite3.connect(self.mapping["localhosts"])) as conn, conn:
            conn.execute("INSERT INTO localhosts (ip_address) VALUES ('2001:db8::10')")
        self.ingest("ipfix", "2001:db8::10", "2001:db8::20")
        self.assertEqual(
            self.query(
                "localhosts",
                "SELECT total_packets_src, total_bytes_src FROM localhosts WHERE ip_address = '2001:db8::10'",
            ),
            [(3, 300)],
        )
        with patch("src.detect.local_flows_detection.handle_alert") as alert:
            process_data()
        alert.assert_called_once()
        self.assertEqual(alert.call_args.args[3], "2001:db8::10")
        self.assertEqual(get_new_flows(), [])
        self.assertEqual(
            self.query(
                "allflows", "SELECT src_ip, dst_ip, packets, bytes FROM allflows"
            ),
            [("2001:db8::10", "2001:db8::20", 3, 300)],
        )
        self.assertEqual(
            self.query(
                "trafficstats",
                "SELECT ip_address, total_packets, total_bytes FROM trafficstats",
            ),
            [("2001:db8::10", 3, 300)],
        )
        bulk_populate_master_flow_view()
        self.assertEqual(
            self.query(
                "explore",
                "SELECT src_ip_int, dst_ip_int, sum_packets, sum_bytes FROM explore",
            ),
            [(None, None, 3, 300)],
        )
        self.assertEqual(get_flows_for_ip("2001:db8::10")[0]["dst_ip"], "2001:db8::20")
        app = Bottle()
        setup_explore_routes(app)
        statuses = []
        body = b"".join(
            app(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/api/explore",
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(),
                    "wsgi.errors": BytesIO(),
                },
                lambda status, headers, exc_info=None: statuses.append(status),
            )
        )
        self.assertTrue(statuses[0].startswith("200"))
        self.assertIn("2001:db8::10", body.decode())

    def test_explore_aggregates_before_enrichment_and_preserves_results(self):
        with closing(sqlite3.connect(self.mapping["allflows"])) as conn, conn:
            conn.executemany(
                """
                INSERT INTO allflows
                    (src_ip, dst_ip, src_port, dst_port, protocol, tags,
                     last_seen, packets, bytes, times_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("192.0.2.1", "198.51.100.1", 50000, 443, 6, "web", "", 2, 20, 1),
                    (
                        "192.0.2.1",
                        "198.51.100.1",
                        50001,
                        443,
                        6,
                        "web",
                        "2026-01-02",
                        3,
                        30,
                        2,
                    ),
                    (
                        "192.0.2.1",
                        "198.51.100.1",
                        443,
                        443,
                        6,
                        "web",
                        "2026-01-03",
                        99,
                        99,
                        99,
                    ),
                    ("192.0.2.1", "198.51.100.1", 50002, 443, 6, "empty", "", 1, 10, 1),
                    (
                        "192.0.2.1",
                        "198.51.100.1",
                        50003,
                        443,
                        6,
                        "empty",
                        None,
                        1,
                        10,
                        1,
                    ),
                    (
                        "192.0.2.1",
                        "198.51.100.1",
                        50004,
                        443,
                        6,
                        "null",
                        None,
                        1,
                        10,
                        1,
                    ),
                    ("192.0.2.1", "198.51.100.1", 50005, 443, 6, "null", "", 1, 10, 1),
                ],
            )
        with closing(sqlite3.connect(self.mapping["localhosts"])) as conn, conn:
            conn.execute(
                "INSERT INTO localhosts (ip_address, local_description, dns_hostname) VALUES (?, ?, ?)",
                ("192.0.2.1", "Device", "local.example"),
            )
        with closing(sqlite3.connect(self.mapping["dnskeyvalue"])) as conn, conn:
            conn.execute(
                "INSERT INTO dnskeyvalue (ip, domain) VALUES (?, ?)",
                ("192.0.2.1", "mapped.example"),
            )

        self.assertTrue(bulk_populate_master_flow_view())
        rows = self.query(
            "explore",
            """SELECT tags, max_last_seen, sum_packets, sum_bytes, sum_times_seen,
                      row_count, src_dns, src_sandoname, concat
               FROM explore ORDER BY tags""",
        )
        self.assertEqual(
            [row[:8] for row in rows],
            [
                ("empty", "", 2, 20, 2, 2, "mapped.example", "Device"),
                ("null", None, 2, 20, 2, 2, "mapped.example", "Device"),
                ("web", "2026-01-02", 5, 50, 3, 2, "mapped.example", "Device"),
            ],
        )
        self.assertEqual(
            rows[2][8],
            "192.0.2.1_198.51.100.1_3221225985_3325256705_443_6_web_"
            "mapped.example__None_None_None_None_None_None_Device__5_50_3_2026-01-02",
        )
        indexes = self.query(
            "explore",
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'explore'",
        )
        self.assertEqual(len(indexes), 7)

    def test_explore_failed_swap_keeps_previous_snapshot(self):
        with closing(sqlite3.connect(self.mapping["explore"])) as conn, conn:
            conn.execute("INSERT INTO explore (src_ip) VALUES ('old snapshot')")
        bad_schema = const.CONST_CREATE_EXPLORE_SQL + (
            "CREATE INDEX broken_explore_index ON explore (missing_column);"
        )
        with patch("src.database.explore.CONST_CREATE_EXPLORE_SQL", bad_schema), patch(
            "src.database.explore.log_error"
        ) as error:
            self.assertFalse(bulk_populate_master_flow_view())

        error.assert_called_once()
        self.assertEqual(
            self.query("explore", "SELECT src_ip FROM explore"), [("old snapshot",)]
        )
        self.assertEqual(
            self.query(
                "explore",
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'explore_staging_%'",
            ),
            [],
        )
        self.assertEqual(
            len(
                self.query(
                    "explore",
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'explore'",
                )
            ),
            7,
        )

    def test_explore_bad_flow_after_staged_batch_keeps_previous_snapshot(self):
        with closing(sqlite3.connect(self.mapping["explore"])) as conn, conn:
            conn.execute("INSERT INTO explore (src_ip) VALUES ('old snapshot')")
        with closing(sqlite3.connect(self.mapping["allflows"])) as conn, conn:
            conn.executemany(
                """INSERT INTO allflows
                   (src_ip, dst_ip, src_port, dst_port, protocol, tags,
                    packets, bytes, times_seen)
                   VALUES ('192.0.2.1', '198.51.100.1', ?, 443, 6, ?, 1, 10, 1)""",
                [(50000 + i, f"{i:04d}") for i in range(1000)]
                + [(None, "zzzz")],
            )
        with patch("src.database.explore.log_error") as error:
            self.assertFalse(bulk_populate_master_flow_view())
        self.assertIn("NULL source or destination port", error.call_args.args[1])
        self.assertEqual(
            self.query("explore", "SELECT src_ip FROM explore"), [("old snapshot",)]
        )
        self.assertEqual(
            self.query(
                "explore",
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'explore_staging_%'",
            ),
            [],
        )

    def test_ipv4_broadcast_tags_preserve_point_to_point_and_host_routes(self):
        for collector in ("netflow", "ipfix"):
            for cidr, source, destination, broadcast in (
                ("192.0.2.0/24", "192.0.2.10", "192.0.2.255", True),
                ("192.0.2.0/31", "192.0.2.0", "192.0.2.1", False),
                ("192.0.2.10/32", "192.0.2.10", "198.51.100.10", False),
            ):
                with self.subTest(collector=collector, cidr=cidr):
                    self.config["LocalNetworks"] = json.dumps([{"cidr": cidr}])
                    self.ingest(collector, source, destination)
                    rows = get_new_flows(clear=True)
                    self.assertEqual(len(rows), 1)
                    self.assertEqual("Broadcast;" in rows[0][11], broadcast)

    def test_ipv6_multicast_linklocal_and_custom_tags(self):
        record = IPFIXDecoder().parse_packet(
            make_message(
                make_template(IPV6_FIELDS),
                make_set(256, make_record("fe80::1", "ff02::1")),
            ),
            ("192.0.2.1", 1),
        )[0]
        record = apply_tags(
            record,
            [],
            set(),
            [["IPv6", "fe80::1", "*", "*", "*"]],
            self.config,
            const.CONST_LINK_LOCAL_RANGE,
        )
        self.assertEqual(record["tags"], "Multicast;LinkLocal;IPv6;")
        self.assertNotIn("Broadcast;", record["tags"])

    def test_custom_tag_numeric_ports_match_both_directions(self):
        self.config["AlertOnCustomTags"] = 1
        base_record = {
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": 6,
        }

        cases = (
            ("quoted forward", "443", {"src_port": 50000, "dst_port": 443}, "Web;"),
            ("numeric forward", 443, {"src_port": 50000, "dst_port": 443}, "Web;"),
            ("quoted reply", "443", {"src_port": 443, "dst_port": 50000}, "Web;"),
            ("numeric reply", 443, {"src_port": 443, "dst_port": 50000}, "Web;"),
            ("wildcard", "*", {"src_port": 12345, "dst_port": 8443}, "Web;"),
            ("nonmatch", "443", {"src_port": 12345, "dst_port": 8443}, ""),
        )

        for name, rule_port, ports, expected in cases:
            with self.subTest(name=name):
                record = apply_tags(
                    {**base_record, **ports},
                    [],
                    set(),
                    [["Web", "*", "*", rule_port, "6"]],
                    self.config,
                    const.CONST_LINK_LOCAL_RANGE,
                )
                self.assertEqual(record["tags"], expected)

    def test_ipv6_metadata_roundtrips_and_enriches_without_overflow(self):
        network = ipaddress.ip_network("2001:db8::/32")
        start, end, mask = (
            int(network.network_address),
            int(network.broadcast_address),
            int(network.netmask),
        )
        self.assertEqual(
            insert_geolocation([(str(network), start, end, mask, "IPv6 Country")]),
            (1, 1),
        )
        self.assertEqual(
            get_all_geolocations(), [(str(network), start, end, mask, "IPv6 Country")]
        )
        self.assertEqual(
            get_country_by_ip_int(start + 10, ip_version=6), "IPv6 Country"
        )
        self.assertEqual(
            insert_asn_records_batch(
                [(str(network), start, end, mask, "64500", "IPv6 ISP")]
            ),
            (True, 1),
        )
        self.assertEqual(get_asn_for_ip("2001:db8::10")["asn"], "64500")
        self.assertTrue(insert_reputation(str(network), start, end, 32))
        self.assertEqual(get_all_reputation_records(), [(str(network), start, end, 32)])
        self.ingest("ipfix", "2001:db8::10", "2001:db8::20")
        with patch("src.detect.local_flows_detection.handle_alert"):
            process_data()
        bulk_populate_master_flow_view()
        flow = get_flows_for_ip("2001:db8::10")[0]
        self.assertEqual(
            (flow["src_country"], flow["dst_asn"], flow["src_isp"]),
            ("IPv6 Country", "64500", "IPv6 ISP"),
        )

    def test_low_ipv6_integer_does_not_match_ipv4_enrichment_or_detection(self):
        self.assertEqual(
            insert_geolocation(
                [("0.0.0.0/8", 0, 16777215, 4278190080, "IPv4 Country")]
            ),
            (1, 1),
        )
        self.assertIsNone(get_country_by_ip_int(1, ip_version=6))
        self.assertEqual(
            insert_asn_records_batch([("0.0.0.0/8", 0, 16777215, 8, "1", "IPv4 ISP")]),
            (True, 1),
        )
        self.assertIsNone(get_asn_for_ip("::1"))
        row = ["2001:db8::10", "::1", 50000, 443, 6, 3, 300, "", "", "", 1, ""]
        with patch("src.detect.detect_geolocation_flows.handle_alert") as geo_alert:
            detect_geolocation_flows(
                [row], {"BannedCountryList": "IPv4 Country"}, get_all_geolocations()
            )
        geo_alert.assert_not_called()
        with patch(
            "src.detect.detect_reputation_flows.handle_alert"
        ) as reputation_alert:
            detect_reputation_flows([row], self.config, [("0.0.0.0/8", 0, 16777215, 8)])
        reputation_alert.assert_not_called()

    def test_ipv6_reputation_and_geolocation_detections(self):
        network = ipaddress.ip_network("2001:db8::/32")
        start, end, mask = (
            int(network.network_address),
            int(network.broadcast_address),
            int(network.netmask),
        )
        self.ingest("ipfix", "2001:db8::10", "2001:db8::20")
        rows = get_new_flows()
        with patch("src.detect.detect_reputation_flows.handle_alert") as alert:
            detect_reputation_flows(rows, self.config, [(str(network), start, end, 32)])
        alert.assert_called_once()
        with patch("src.detect.detect_geolocation_flows.handle_alert") as alert:
            detect_geolocation_flows(
                rows,
                {"BannedCountryList": "Blocked"},
                [(str(network), start, end, mask, "Blocked")],
            )
        alert.assert_called_once()

    def test_ipv6_reputation_import_with_ipv4_exclusions(self):
        with patch.object(reputation.requests, "get") as get:
            get.return_value.text = "192.0.2.0/24\n2001:db8::/32\n"
            reputation.import_reputation_list(
                {
                    "ReputationUrl": "https://example.invalid/list",
                    "ReputationListRemove": "192.0.2.0/24",
                }
            )
        records = get_all_reputation_records()
        self.assertEqual([row[0] for row in records], ["2001:db8::/32"])
        self.assertEqual(records[0][1], int(ipaddress.ip_address("2001:db8::")))

    def test_maxmind_import_reads_both_address_families_and_local_ipv6(self):
        for filename, data in (
            (
                "GeoLite2-Country-Locations-en.csv",
                "geoname_id,country_name\n1,Example\n",
            ),
            (
                "GeoLite2-Country-Blocks-IPv4.csv",
                "network,geoname_id\n192.0.2.0/24,1\n",
            ),
            (
                "GeoLite2-Country-Blocks-IPv6.csv",
                "network,geoname_id\n2001:db9::/32,1\n",
            ),
        ):
            Path(self.temp.name, filename).write_text(data, encoding="utf-8")
        with patch.object(
            geolocation, "CONST_GEOLOCATION_DB", self.mapping["geolocation"]
        ), patch.object(
            geolocation,
            "get_config_settings",
            return_value={
                **self.config,
                "MaxMindAPIKey": "test-key",
                "OtherNetworks": "REMOTE4=198.51.100.0/24, REMOTE6=2001:db8:2::/64",
            },
        ), patch.object(
            geolocation.requests, "get"
        ) as get:
            get.return_value.status_code = 503
            geolocation.create_geolocation_db()
        networks = {row[0] for row in get_all_geolocations()}
        self.assertTrue(
            {"192.0.2.0/24", "2001:db9::/32", "2001:db8::/64", "ff00::/8"}.issubset(
                networks
            )
        )
        self.assertEqual(geolocation.lookup_ip_country("2001:db9::1"), "Example")
        self.assertEqual(geolocation.lookup_ip_country("198.51.100.20"), "REMOTE4")
        self.assertEqual(geolocation.lookup_ip_country("2001:db8:2::20"), "REMOTE6")

    def test_asn_import_reads_combined_ipv4_ipv6_data(self):
        Path(self.temp.name, "asn_full.json").write_text(
            json.dumps(
                {
                    "64500": {
                        "ipv4": ["192.0.2.0/24"],
                        "ipv6": ["2001:db8::/32"],
                        "organization": {"name": "Example ISP"},
                    },
                }
            ),
            encoding="utf-8",
        )
        with patch.object(ipasn, "CONST_IPASN_DB", self.mapping["ipasn"]), patch.object(
            ipasn, "_get_remote_etag", return_value=None
        ), patch.object(ipasn, "_download_with_resume", return_value=""), patch.object(
            ipasn.zipfile, "ZipFile"
        ):
            ipasn.create_asn_database()
        self.assertEqual(get_asn_for_ip("192.0.2.1")["asn"], "64500")
        self.assertEqual(get_asn_for_ip("2001:db8::1")["isp_name"], "Example ISP")

    def test_readiness_reports_ports_owned_by_collectors(self):
        ready = Queue()
        owned = {}

        def run(address, requested_port, parser, name, source, **kwargs):
            self.assertEqual(requested_port, 0)
            # The allocator immediately reuses a port once its owner closes it.
            port = next(port for port in (49152, 49153) if port not in owned)
            listener = Mock()
            listener.getsockname.return_value = (address, port)
            listener.close.side_effect = lambda: owned.pop(port)
            owned[port] = listener
            flow_collector.collect_flow_packets(
                listener, Queue(), kwargs["stop_event"], name, Mock()
            )

        with patch(f"{__name__}.run_flow_collector", side_effect=run), patch(
            f"{__name__}.collect_flow_packets"
        ) as receive:
            for source in ("netflow", "ipfix"):
                run_test_collector(self.mapping, 0, source, Mock(), ready)

        ports = dict([ready.get_nowait(), ready.get_nowait()])
        self.assertEqual(ports, {"netflow": 49152, "ipfix": 49153})
        self.assertEqual(set(ports.values()), set(owned))
        self.assertEqual(receive.call_count, 2)

    def test_live_udp_collectors_coexist_in_separate_processes(self):
        ctx = multiprocessing.get_context("spawn")
        stop_event = ctx.Event()
        ready = ctx.Queue()
        processes = [
            ctx.Process(
                target=run_test_collector,
                args=(self.mapping, 0, source, stop_event, ready),
            )
            for source in ("netflow", "ipfix")
        ]
        try:
            for process in processes:
                process.start()
            ports = dict([ready.get(timeout=15), ready.get(timeout=15)])
            self.assertEqual(set(ports), {"netflow", "ipfix"})
            self.assertEqual(len(set(ports.values())), 2)
            self.assertTrue(all(port > 0 for port in ports.values()))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as exporter:
                exporter.sendto(make_netflow_packet(), ("127.0.0.1", ports["netflow"]))
                exporter.sendto(
                    make_netcontrol_message([make_netcontrol_record()]),
                    ("127.0.0.1", ports["ipfix"]),
                )
                largest_packet = make_netcontrol_message(
                    ipv6=[make_netcontrol_record("2001:db8::10", "2001:db8::20")] * 30,
                )
                self.assertEqual(len(largest_packet), 2416)
                exporter.sendto(
                    largest_packet,
                    ("127.0.0.1", ports["ipfix"]),
                )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                rows = self.query(
                    "newflows", "SELECT packets, bytes FROM newflows ORDER BY src_ip"
                )
                if (
                    rows == [(5, 500), (90, 9000)]
                    and get_config_settings().get("TotalFlows") == 32
                ):
                    break
                time.sleep(0.05)
            self.assertEqual(rows, [(5, 500), (90, 9000)])
            self.assertEqual(get_config_settings()["TotalFlows"], 32)
            self.assertEqual(
                self.query(
                    "senderstats",
                    "SELECT sender_ip, collector, packet_count, flow_count FROM senderstats "
                    "ORDER BY collector",
                ),
                [("127.0.0.1", "ipfix", 2, 31), ("127.0.0.1", "netflow", 1, 1)],
            )
            self.assertTrue(all(process.is_alive() for process in processes))
        finally:
            stop_event.set()
            for process in processes:
                if process.pid is not None:
                    process.join(timeout=5)
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=5)
            ready.close()
            ready.join_thread()
        self.assertEqual([process.exitcode for process in processes], [0, 0])

    @unittest.skipUnless(socket.has_ipv6, "IPv6 transport is unavailable")
    def test_live_ipv6_udp_transport_accepts_both_record_families(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as listener:
                listener.bind(("::1", 0))
        except OSError as exc:
            self.skipTest(f"IPv6 loopback is unavailable: {exc}")
        ctx = multiprocessing.get_context("spawn")
        stop_event, ready = ctx.Event(), ctx.Queue()
        process = ctx.Process(
            target=run_test_collector,
            args=(self.mapping, 0, "ipfix", stop_event, ready, "::1"),
        )
        try:
            process.start()
            source, port = ready.get(timeout=15)
            self.assertEqual(source, "ipfix")
            self.assertGreater(port, 0)
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as exporter:
                exporter.sendto(
                    make_netcontrol_message(
                        [make_netcontrol_record()],
                        [make_netcontrol_record("2001:db8::10", "2001:db8::20")],
                    ),
                    ("::1", port),
                )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                rows = self.query("newflows", "SELECT packets, bytes FROM newflows")
                if (
                    rows == [(3, 300)] * 2
                    and get_config_settings().get("TotalFlows") == 2
                ):
                    break
                time.sleep(0.05)
            self.assertEqual(rows, [(3, 300)] * 2)
            self.assertEqual(get_config_settings()["TotalFlows"], 2)
            self.assertTrue(process.is_alive())
        finally:
            stop_event.set()
            if process.pid is not None:
                process.join(timeout=5)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)
            ready.close()
            ready.join_thread()
        self.assertEqual(process.exitcode, 0)

    def test_ipfix_waits_for_bootstrap_and_independent_enable_flag(self):
        with patch.object(
            ipfix_process, "collector_dependencies_ready", return_value=True
        ), patch.object(
            ipfix_process,
            "get_config_settings",
            side_effect=[
                {"CollectorInitialized": 0, "StartIpfixCollector": 1},
                {"CollectorInitialized": 1, "StartIpfixCollector": "0"},
                {
                    "CollectorInitialized": 1,
                    "StartIpfixCollector": "1",
                    "StartCollector": 0,
                },
            ],
        ), patch.object(
            ipfix_process.time, "sleep"
        ) as sleep, patch.object(
            ipfix_process, "handle_ipfix"
        ) as handle:
            ipfix_process.main()
        handle.assert_called_once_with()
        self.assertEqual(sleep.call_count, 3)

    def test_ipfix_dependency_check_does_not_clear_queued_flows(self):
        self.ingest("netflow")
        self.assertTrue(ipfix_process.collector_dependencies_ready())
        self.assertEqual(len(get_new_flows()), 1)

    def test_supervisor_watchdog_and_defaults_include_both_collectors(self):
        config = configparser.ConfigParser()
        config.read(Path(__file__).resolve().parents[1] / "src" / "super.conf")
        for name in ("collector", "ipfix"):
            self.assertIn(name, required_processes)
            self.assertEqual(
                config[f"program:{name}"]["command"], f"python -m src.processes.{name}"
            )
            self.assertEqual(config[f"program:{name}"]["autostart"], "true")
            self.assertEqual(config[f"program:{name}"]["autorestart"], "true")
        defaults = dict(const.CONST_INSTALL_CONFIGS)
        self.assertEqual(
            (defaults["StartCollector"], defaults["StartIpfixCollector"]), ("1", "1")
        )
        self.assertNotEqual(
            const.CONST_COLLECTOR_LISTEN_PORT, const.CONST_IPFIX_LISTEN_PORT
        )


if __name__ == "__main__":
    unittest.main()
