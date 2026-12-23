import configparser
import json
import os
import shutil
import socket
import sqlite3
import threading
import time
import unittest
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO
from pathlib import Path
from queue import Queue
from unittest.mock import Mock, patch

from bottle import Bottle

from src import const
from src.database.core import create_table
from src.database.newflows import SyntheticFlowRow, get_new_flows, update_new_flows
from src.database.synthetics import (
    complete_probe,
    delete_aged_synthetics,
    get_synthetic_stats,
    identify_probe,
    identify_probes,
    send_registered_probe,
)
from src.notifications.core import handle_alert
from src.processes.synthetics import run_synthetics
from src.processes.watchdog import required_processes
from src.routers.synthetics import setup_synthetics_routes
from src.utils.detections import process_data, run_detectors
from src.utils.flow_collector import (
    collect_flow_packets,
    process_flow_batch,
    process_flow_packets,
    run_flow_collector,
)
from src.utils.ipfix import IPFIXDecoder
from src.utils.netflow import parse_netflow_v5_packet
from src.utils.synthetic_context import is_synthetic, synthetic_execution
from src.utils.synthetics import encode_probe, send_probe


class SyntheticTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path.cwd() / (".synthetic-tests-" + uuid.uuid4().hex)
        self.directory.mkdir()
        self.addCleanup(lambda: shutil.rmtree(self.directory))
        self.mapping = {
            key: str(self.directory / (key + ".db")) for key in const.TABLE_DB_MAP
        }
        for target, kwargs in (("src.const.TABLE_DB_MAP", {"values": self.mapping}),):
            patcher = patch.dict(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        for target, kwargs in (
            (
                "src.utils.locallogging.get_config_settings_detached",
                {"return_value": {}},
            ),
            ("src.utils.locallogging.insert_action_detached", {}),
            ("src.utils.locallogging.SITE", {"new": "TEST"}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        for table, schema in (
            ("configuration", const.CONST_CREATE_CONFIG_SQL),
            ("newflows", const.CONST_CREATE_NEWFLOWS_SQL),
            ("synthetics", const.CONST_CREATE_SYNTHETICS_SQL),
            ("allflows", const.CONST_CREATE_ALLFLOWS_SQL),
            ("trafficstats", const.CONST_CREATE_TRAFFICSTATS_SQL),
            ("senderstats", const.CONST_CREATE_SENDERSTATS_SQL),
            ("localhosts", const.CONST_CREATE_LOCALHOSTS_SQL),
            ("ignorelist", const.CONST_CREATE_IGNORELIST_SQL),
            ("alerts", const.CONST_CREATE_ALERTS_SQL),
            ("actions", const.CONST_CREATE_ACTIONS_SQL),
        ):
            create_table(schema, table)
        self.config = {
            "LocalNetworks": json.dumps(
                [{"cidr": "192.168.1.0/24", "router": "192.168.1.1"}]
            ),
            "TagEntries": "[]",
            "CollectorProcessingInterval": 1,
            "WriteNewFlowsToCsv": 0,
            "ScheduleProcessor": 1,
            "CleanNewFlows": 1,
            "NewHostsDetection": 1,
            "NewOutboundDetection": 2,
            "CollectorInitialized": 1,
            "StartCollector": 1,
            "StartIpfixCollector": 1,
        }
        self.configure()
        self.record = {
            "src_ip": "192.168.1.10",
            "dst_ip": "198.18.1.2",
            "src_port": 51000,
            "dst_port": 53,
            "protocol": 17,
            "packets": 3,
            "bytes": 400,
        }

    def configure(self):
        with closing(sqlite3.connect(self.mapping["configuration"])) as conn, conn:
            conn.executemany(
                "INSERT OR REPLACE INTO configuration(key, value) VALUES (?, ?)",
                self.config.items(),
            )

    def query(self, table, sql, args=()):
        with closing(sqlite3.connect(self.mapping[table])) as conn:
            return conn.execute(sql, args).fetchall()

    def register(self, collector="netflow", record=None, sent_ns=None, callback=None):
        record = record or self.record
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 52000)
        packet = encode_probe(collector, record)
        sock.sendto.side_effect = callback or (lambda packet, addr: len(packet))
        probe_id = uuid.uuid4().hex
        if sent_ns is None:
            send_registered_probe(
                sock, ("127.0.0.1", 2055), collector, probe_id, record, packet
            )
        else:
            with patch(
                "src.database.synthetics.time.time_ns", return_value=sent_ns
            ), patch("src.database.synthetics.time.time", return_value=sent_ns / 1e9):
                send_registered_probe(
                    sock, ("127.0.0.1", 2055), collector, probe_id, record, packet
                )
        return probe_id, packet

    def ingest(self, collector, packet, exporter=("127.0.0.1", 52000)):
        parser = (
            IPFIXDecoder().parse_packet
            if collector == "ipfix"
            else parse_netflow_v5_packet
        )
        process_flow_batch(
            [(packet, exporter)], parser, collector, collector, self.config, []
        )

    def test_hourly_creation_protocol_separation_latency_late_completion_and_dedupe(
        self,
    ):
        hour = int(
            datetime.now().replace(minute=0, second=0, microsecond=0).timestamp()
        )
        sent_ns = (hour - 1) * 1_000_000_000
        first, _ = self.register(sent_ns=sent_ns)
        second, _ = self.register(
            record={**self.record, "src_port": 51001}, sent_ns=sent_ns
        )
        ipfix, _ = self.register("ipfix", sent_ns=sent_ns)
        self.assertTrue(complete_probe(first, sent_ns + 1_250_000))
        self.assertTrue(complete_probe(second, sent_ns + 2_750_000))
        self.assertTrue(complete_probe(ipfix, sent_ns))
        self.assertFalse(complete_probe(first, sent_ns + 9_000_000))
        # Completion in the next hour still updates the sent hour.
        third, _ = self.register(
            record={**self.record, "src_port": 51002}, sent_ns=sent_ns
        )
        self.assertTrue(complete_probe(third, hour * 1_000_000_000 + 1_000_000))
        stats = get_synthetic_stats()["stats"]
        self.assertEqual(len(stats), 200)
        previous_hour = datetime.fromtimestamp(hour - 3600).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        netflow = next(
            row
            for row in stats
            if row["protocol"] == "netflow" and row["hour"] == previous_hour
        )
        self.assertEqual(
            (netflow["sent"], netflow["processed"], netflow["loss"]), (3, 3, 0)
        )
        self.assertEqual(netflow["loss_pct"], 0)
        self.assertEqual(netflow["min_latency_ms"], 1.25)
        self.assertEqual(netflow["max_latency_ms"], 1001)
        self.assertAlmostEqual(netflow["avg_latency_ms"], 335)
        ipfix_row = next(
            row
            for row in stats
            if row["protocol"] == "ipfix" and row["hour"] == previous_hour
        )
        self.assertEqual(ipfix_row["min_latency_ms"], 0)
        empty = next(
            row
            for row in stats
            if row["hour"] == datetime.fromtimestamp(hour).strftime("%Y-%m-%d %H:%M:%S")
        )
        self.assertIsNone(empty["avg_latency_ms"])
        self.assertIsNone(empty["loss_pct"])

    def test_loss_percentage_counts_unfinished_probes_without_a_deadline(self):
        sent_ns = time.time_ns()
        first, _ = self.register(sent_ns=sent_ns)
        self.register(record={**self.record, "src_port": 51001}, sent_ns=sent_ns)
        complete_probe(first, sent_ns + 1_000_000)
        hour = int(
            datetime.fromtimestamp(sent_ns / 1e9)
            .replace(minute=0, second=0, microsecond=0)
            .timestamp()
        )
        row = next(
            row
            for row in get_synthetic_stats()["stats"]
            if row["protocol"] == "netflow"
            and row["hour"]
            == datetime.fromtimestamp(hour).strftime("%Y-%m-%d %H:%M:%S")
        )
        self.assertEqual(
            (row["sent"], row["processed"], row["loss"], row["loss_pct"]), (2, 1, 1, 50)
        )
        self.assertEqual(
            self.query(
                "synthetics",
                "SELECT loss_pct FROM synthetics WHERE protocol = ? AND hour = ?",
                ("netflow", hour),
            ),
            [(50,)],
        )

    def test_retention_purges_pending_ledger_and_keeps_100_buckets_when_idle(self):
        hour = int(
            datetime.now().replace(minute=0, second=0, microsecond=0).timestamp()
        )
        probe_id, packet = self.register(sent_ns=hour * 1_000_000_000)
        self.ingest("netflow", packet)
        delete_aged_synthetics(hour + 99 * 3600)
        self.assertEqual(
            len(self.query("synthetics", "SELECT * FROM synthetic_probes")), 1
        )
        delete_aged_synthetics(hour + 100 * 3600)
        self.assertEqual(
            self.query("synthetics", "SELECT COUNT(*) FROM synthetic_probes"), [(0,)]
        )
        self.assertEqual(
            self.query("newflows", "SELECT COUNT(*) FROM synthetic_newflows"), [(0,)]
        )
        self.assertEqual(
            self.query(
                "synthetics",
                "SELECT protocol, COUNT(*) FROM synthetics GROUP BY protocol",
            ),
            [("ipfix", 100), ("netflow", 100)],
        )
        self.assertFalse(complete_probe(probe_id, (hour + 100 * 3600) * 1_000_000_000))

    def test_container_timezone_controls_hour_boundaries_api_and_retention(self):
        for offset in (timedelta(hours=9), timedelta(hours=5, minutes=45)):
            with self.subTest(offset=offset):
                with closing(sqlite3.connect(self.mapping["synthetics"])) as conn, conn:
                    conn.execute("DELETE FROM synthetic_probes")
                    conn.execute("DELETE FROM synthetics")
                local_zone = timezone(offset)
                sent = datetime(2026, 11, 30, 7, 59, 59, tzinfo=local_zone).timestamp()
                with patch("src.database.synthetics.datetime") as local_datetime, patch(
                    "src.database.synthetics.time.time", return_value=sent + 2
                ):
                    local_datetime.fromtimestamp.side_effect = (
                        lambda timestamp: datetime.fromtimestamp(timestamp, local_zone)
                    )
                    probe_id, _ = self.register(sent_ns=int(sent * 1e9))
                    complete_probe(probe_id, int((sent + 2) * 1e9))
                    stats = get_synthetic_stats()["stats"]
                    self.assertEqual(len(stats), 200)
                    row = next(
                        row
                        for row in stats
                        if row["protocol"] == "netflow"
                        and row["hour"] == "2026-11-30 07:00:00"
                    )
                    self.assertEqual(
                        (row["sent"], row["processed"], row["min_latency_ms"]),
                        (1, 1, 2000),
                    )
                    expected_hour = int(
                        datetime(2026, 11, 30, 7, tzinfo=local_zone).timestamp()
                    )
                    self.assertEqual(
                        self.query(
                            "synthetics", "SELECT sent_hour FROM synthetic_probes"
                        ),
                        [(expected_hour,)],
                    )
                    delete_aged_synthetics(expected_hour + 100 * 3600)
                    self.assertEqual(
                        self.query(
                            "synthetics", "SELECT COUNT(*) FROM synthetic_probes"
                        ),
                        [(0,)],
                    )
                    self.assertEqual(
                        self.query(
                            "synthetics",
                            "SELECT protocol, COUNT(*) FROM synthetics GROUP BY protocol",
                        ),
                        [("ipfix", 100), ("netflow", 100)],
                    )

    def test_repeated_daylight_saving_hour_keeps_distinct_buckets(self):
        transition = datetime(2026, 11, 1, 6, tzinfo=timezone.utc).timestamp()

        def local_datetime(timestamp):
            offset = -5 if timestamp >= transition else -4
            return datetime.fromtimestamp(timestamp, timezone(timedelta(hours=offset)))

        with patch("src.database.synthetics.datetime") as local_clock, patch(
            "src.database.synthetics.time.time", return_value=transition + 1801
        ):
            local_clock.fromtimestamp.side_effect = local_datetime
            for index, sent in enumerate((transition - 1800, transition + 1800)):
                probe_id, _ = self.register(
                    record={**self.record, "src_port": 51000 + index},
                    sent_ns=int(sent * 1e9),
                )
                complete_probe(probe_id, int((sent + 1) * 1e9))
            stats = get_synthetic_stats()["stats"]
            self.assertEqual(len(stats), 200)
            repeated = [
                row
                for row in stats
                if row["protocol"] == "netflow" and row["hour"] == "2026-11-01 01:00:00"
            ]
            self.assertEqual(len(repeated), 2)
            self.assertTrue(
                all(row["sent"] == row["processed"] == 1 for row in repeated)
            )
            self.assertEqual(
                self.query(
                    "synthetics",
                    "SELECT COUNT(DISTINCT sent_hour) FROM synthetic_probes",
                ),
                [(2,)],
            )

    def test_actual_wire_packets_are_unique_and_each_ipfix_is_self_contained(self):
        tuples = set()
        for collector in ("netflow", "ipfix"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(2)
                env = "COLLECTOR" if collector == "netflow" else "IPFIX"
                with patch.dict(
                    os.environ,
                    {
                        env + "_LISTEN_ADDRESS": "127.0.0.1",
                        env + "_LISTEN_PORT": str(receiver.getsockname()[1]),
                    },
                ):
                    for _ in range(10):
                        probe_id = send_probe(collector, self.config)
                        packet, addr = receiver.recvfrom(65535)
                        parser = (
                            IPFIXDecoder().parse_packet
                            if collector == "ipfix"
                            else parse_netflow_v5_packet
                        )
                        records = parser(packet, addr)
                        self.assertEqual(len(records), 1)
                        self.assertEqual(
                            identify_probe(collector, addr, records[0])[0], probe_id
                        )
                        five_tuple = tuple(
                            records[0][key]
                            for key in (
                                "src_ip",
                                "dst_ip",
                                "src_port",
                                "dst_port",
                                "protocol",
                            )
                        )
                        self.assertNotIn(five_tuple, tuples)
                        tuples.add(five_tuple)
                        self.ingest(collector, packet, addr)
        rows = get_new_flows(clear=True)
        self.assertEqual(len(rows), 20)
        self.assertTrue(
            all(isinstance(row, SyntheticFlowRow) and len(row) == 12 for row in rows)
        )
        # Reading/clearing real traffic cannot lose uncompleted probes.
        self.assertEqual(len(get_new_flows(clear=True)), 20)
        process_data()
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(20, 20)],
        )
        for table in (
            "allflows",
            "trafficstats",
            "senderstats",
            "localhosts",
            "alerts",
            "actions",
        ):
            self.assertEqual(self.query(table, f"SELECT COUNT(*) FROM {table}"), [(0,)])
        self.assertEqual(
            self.query(
                "configuration",
                "SELECT value FROM configuration WHERE key IN "
                "('TotalPackets', 'TotalBytes', 'TotalFlows')",
            ),
            [(0,), (0,), (0,)],
        )
        self.assertEqual(get_new_flows(), [])

    def test_live_collectors_udp_queue_to_processor_completion(self):
        stop = threading.Event()
        threads = []
        errors = []
        ready = Queue()

        def report_bound_port(listener, *args):
            ready.put(listener.getsockname()[1])
            collect_flow_packets(listener, *args)

        receiver_patch = patch(
            "src.utils.flow_collector.collect_flow_packets",
            side_effect=report_bound_port,
        )
        receiver_patch.start()
        try:
            for collector in ("netflow", "ipfix"):
                parser = (
                    IPFIXDecoder().parse_packet
                    if collector == "ipfix"
                    else parse_netflow_v5_packet
                )

                def run(collector=collector, parser=parser):
                    try:
                        run_flow_collector(
                            "127.0.0.1",
                            0,
                            parser,
                            collector,
                            collector,
                            stop_event=stop,
                        )
                    except Exception as exc:
                        errors.append(exc)

                thread = threading.Thread(target=run)
                thread.start()
                threads.append(thread)
                port = ready.get(timeout=3)
                self.assertGreater(port, 0)
                env = "COLLECTOR" if collector == "netflow" else "IPFIX"
                with patch.dict(
                    os.environ,
                    {
                        env + "_LISTEN_ADDRESS": "127.0.0.1",
                        env + "_LISTEN_PORT": str(port),
                    },
                ):
                    send_probe(collector, self.config)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if self.query(
                    "newflows", "SELECT COUNT(*) FROM synthetic_newflows"
                ) == [(2,)]:
                    break
                time.sleep(0.05)
            self.assertEqual(
                self.query("newflows", "SELECT COUNT(*) FROM synthetic_newflows"),
                [(2,)],
            )
            process_data()
            stats = self.query(
                "synthetics",
                "SELECT protocol, SUM(sent), SUM(processed) FROM synthetics GROUP BY protocol",
            )
            self.assertEqual(stats, [("ipfix", 1, 1), ("netflow", 1, 1)])
            latency = self.query(
                "synthetics",
                "SELECT latency_min_ms FROM synthetics WHERE processed > 0",
            )
            self.assertTrue(all(row[0] > 0 for row in latency))
            self.assertEqual(
                self.query("newflows", "SELECT COUNT(*) FROM newflows"), [(0,)]
            )
        finally:
            stop.set()
            for thread in threads:
                thread.join(4)
                self.assertFalse(thread.is_alive())
            receiver_patch.stop()
        self.assertEqual(errors, [])

    def test_exact_endpoint_and_collector_exclusion_does_not_collide_with_real_flow(
        self,
    ):
        probe_id, packet = self.register()
        self.ingest("netflow", packet)
        self.ingest("netflow", packet, ("127.0.0.1", 52001))
        self.ingest("netflow", packet, ("127.0.0.2", 52000))
        self.ingest("ipfix", encode_probe("ipfix", self.record))
        rows = get_new_flows()
        real = [row for row in rows if not isinstance(row, SyntheticFlowRow)]
        self.assertEqual((len(rows), len(real), real[0][5]), (2, 1, 9))
        self.assertEqual(rows[1].probe_id, probe_id)
        process_data()
        self.assertEqual(
            self.query("allflows", "SELECT packets, times_seen FROM allflows"), [(9, 3)]
        )
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )

    def test_batch_probe_matching_preserves_exporter_and_datagram_order(self):
        first_id, first_packet = self.register()
        completed_id, completed_packet = self.register(
            record={**self.record, "src_port": 51001}
        )
        self.assertTrue(complete_probe(completed_id))
        real_packet = encode_probe("netflow", {**self.record, "src_port": 51002})
        with patch(
            "src.utils.flow_collector.identify_probes", wraps=identify_probes
        ) as lookup:
            process_flow_batch(
                [
                    (first_packet, ("127.0.0.1", 52000)),
                    (first_packet, ("127.0.0.1", 52001)),
                    (completed_packet, ("127.0.0.1", 52000)),
                    (real_packet, ("127.0.0.1", 52000)),
                ],
                parse_netflow_v5_packet,
                "netflow",
                "netflow",
                self.config,
                [],
            )
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(
            self.query("newflows", "SELECT probe_id FROM synthetic_newflows"),
            [(first_id,)],
        )
        self.assertEqual(
            self.query(
                "newflows", "SELECT src_port, packets FROM newflows ORDER BY src_port"
            ),
            [(51000, 3), (51002, 3)],
        )
        self.assertEqual(
            self.query(
                "senderstats", "SELECT packet_count, flow_count FROM senderstats"
            ),
            [(2, 2)],
        )

    def test_synthetic_does_not_contaminate_real_many_destination_aggregation(self):
        self.config.update(
            NewHostsDetection=0,
            NewOutboundDetection=0,
            ManyDestinationsDetection=2,
            MaxUniqueDestinations=1,
        )
        self.configure()
        _, packet = self.register()
        self.ingest("netflow", packet)
        self.ingest(
            "netflow",
            encode_probe("netflow", {**self.record, "dst_ip": "198.18.1.3"}),
            ("127.0.0.1", 52001),
        )
        process_data()
        self.assertEqual(self.query("alerts", "SELECT COUNT(*) FROM alerts"), [(0,)])
        self.assertEqual(
            self.query("allflows", "SELECT COUNT(*) FROM allflows"), [(1,)]
        )
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )

    def test_synthetic_never_writes_csv_and_suppresses_alert_before_database(self):
        _, packet = self.register()
        self.config["WriteNewFlowsToCsv"] = 1
        with patch("src.utils.flow_collector.write_new_flow_to_csv") as csv:
            self.ingest("netflow", packet)
            csv.assert_not_called()
        with patch("src.notifications.core.get_localhost_by_ip") as lookup, patch(
            "src.notifications.core.log_alert_to_db"
        ) as alert, patch(
            "src.notifications.core.send_telegram_message"
        ) as telegram, patch(
            "src.notifications.core.send_discord_message"
        ) as discord:
            with synthetic_execution():
                handle_alert(
                    self.config, "NewOutboundDetection", "", "", "", "", "", "", ""
                )
            for mock in (lookup, alert, telegram, discord):
                mock.assert_not_called()

    def test_swallowed_detector_error_is_not_acknowledged_and_retries_successfully(
        self,
    ):
        _, packet = self.register()
        self.ingest("netflow", packet)
        with patch(
            "src.detect.detect_new_outbound_connections.is_ip_in_range",
            side_effect=ValueError("broken"),
        ):
            process_data()
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(0,)]
        )
        self.assertEqual(len(get_new_flows()), 1)
        self.assertFalse(is_synthetic())
        process_data()
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )
        self.assertEqual(get_new_flows(), [])

    def test_real_detector_exception_does_not_block_synthetic_completion(self):
        _, packet = self.register()
        self.ingest("netflow", packet)
        self.ingest("netflow", packet, ("127.0.0.1", 52001))

        def fail_real(rows, config, synthetic=False, **kwargs):
            if not synthetic:
                raise ValueError("real detector failed")
            return run_detectors(rows, config, synthetic=synthetic, **kwargs)

        with patch("src.utils.detections.run_detectors", side_effect=fail_real), patch(
            "src.utils.detections.log_error"
        ) as error:
            process_data()
        error.assert_called_once()
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(1, 1)],
        )
        self.assertEqual(
            self.query("allflows", "SELECT COUNT(*) FROM allflows"), [(1,)]
        )
        self.assertEqual(get_new_flows(), [])

    def test_collector_retry_preserves_synthetic_identity_without_redecoding(self):
        _, packet = self.register(collector="ipfix")
        packet_queue = Queue()
        packet_queue.put((packet, ("127.0.0.1", 52000), time.time()))
        stop = Mock()
        stop.is_set.side_effect = [False, False, True]
        parser = Mock(wraps=IPFIXDecoder().parse_packet)
        writes = 0

        def fail_write_once(records, ignorelist_activity=None):
            nonlocal writes
            writes += 1
            if writes == 1:
                raise sqlite3.OperationalError("temporary write failure")
            return update_new_flows(records, ignorelist_activity=ignorelist_activity)

        with patch(
            "src.utils.flow_collector.get_config_settings", return_value=self.config
        ), patch(
            "src.utils.flow_collector.get_ignorelist",
            return_value=[("wildcard", "*", "*", "*", "*")],
        ), patch(
            "src.utils.flow_collector.update_new_flows", side_effect=fail_write_once
        ):
            process_flow_packets(packet_queue, parser, "IPFIX", "ipfix", stop)
        parser.assert_called_once()
        rows = get_new_flows()
        self.assertEqual(len(rows), 1)
        self.assertIsInstance(rows[0], SyntheticFlowRow)
        self.assertEqual(rows[0][11], "IgnoreList;IgnoreList_wildcard;")
        process_data()
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(1, 1)],
        )
        self.assertEqual(get_new_flows(), [])

    def test_synthetic_batch_loads_enrichment_once_per_processing_run(self):
        self.config.update(GeolocationFlowsDetection=1, ReputationListDetection=1)
        self.configure()
        for port in (51000, 51001, 51002):
            _, packet = self.register(record={**self.record, "src_port": port})
            self.ingest("netflow", packet)
        with patch(
            "src.utils.detections.load_geolocation_data", return_value=[]
        ) as geo, patch(
            "src.utils.detections.load_reputation_data", return_value=[]
        ) as reputation, patch(
            "src.utils.detections.detect_geolocation_flows"
        ) as geo_detector, patch(
            "src.utils.detections.detect_reputation_flows"
        ) as reputation_detector:
            process_data()
            geo.assert_called_once()
            reputation.assert_called_once()
            _, packet = self.register(record={**self.record, "src_port": 51003})
            self.ingest("netflow", packet)
            process_data()
        self.assertEqual(geo.call_count, 2)
        self.assertEqual(reputation.call_count, 2)
        self.assertEqual(geo_detector.call_count, 4)
        self.assertEqual(reputation_detector.call_count, 4)
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(4, 4)],
        )

    def test_shared_enrichment_failure_is_isolated_and_retried_next_cycle(self):
        self.config.update(
            GeolocationFlowsDetection=1,
            ReputationListDetection=1,
            AlertOnCustomTags=1,
        )
        self.configure()
        for port in (51000, 51001, 51002):
            _, packet = self.register(record={**self.record, "src_port": port})
            self.ingest("netflow", packet)
        self.ingest("netflow", packet, ("127.0.0.1", 52001))
        with patch(
            "src.utils.detections.load_geolocation_data",
            side_effect=ValueError("geolocation network='bad', field=start_ip"),
        ) as geo, patch(
            "src.utils.detections.load_reputation_data", return_value=[]
        ) as reputation, patch(
            "src.utils.detections.detect_geolocation_flows"
        ) as geo_detector, patch(
            "src.utils.detections.detect_reputation_flows"
        ) as reputation_detector, patch(
            "src.utils.detections.detect_custom_tag"
        ) as custom, patch(
            "src.utils.detections.log_warn"
        ) as warning, patch(
            "src.utils.detections.log_error"
        ) as error:
            process_data()
            geo.assert_called_once()
            reputation.assert_called_once()
            geo_detector.assert_not_called()
            reputation_detector.assert_called_once()
            custom.assert_called_once()
            error.assert_called_once()
            self.assertIn("coverage incomplete", error.call_args.args[1])
            self.assertTrue(
                any("field=start_ip" in c.args[1] for c in warning.call_args_list)
            )
            self.assertEqual(
                len(get_new_flows()), 3, "Incomplete probes must stay pending"
            )
            self.assertEqual(
                self.query("synthetics", "SELECT SUM(processed) FROM synthetics"),
                [(0,)],
            )
            self.assertEqual(
                self.query("allflows", "SELECT COUNT(*) FROM allflows"), [(1,)]
            )
            geo.side_effect = None
            geo.return_value = []
            process_data()
            self.assertEqual(geo.call_count, 2)
            self.assertEqual(reputation.call_count, 2)
            self.assertEqual(geo_detector.call_count, 3)
            self.assertEqual(reputation_detector.call_count, 4)
        self.assertEqual(get_new_flows(), [])
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(3,)]
        )

    def test_missing_reference_snapshot_is_not_successful_empty_coverage(self):
        for key, loader, detector in (
            (
                "GeolocationFlowsDetection",
                "load_geolocation_data",
                "detect_geolocation_flows",
            ),
            (
                "ReputationListDetection",
                "load_reputation_data",
                "detect_reputation_flows",
            ),
        ):
            for missing in (None, False):
                with self.subTest(key=key, missing=missing), patch(
                    f"src.utils.detections.{loader}", return_value=missing
                ) as load, patch(
                    f"src.utils.detections.{detector}"
                ) as unavailable, patch(
                    "src.utils.detections.detect_custom_tag"
                ) as independent:
                    config = {key: 1, "AlertOnCustomTags": 1}
                    cache = {}
                    self.assertIs(run_detectors([], config, enrichment=cache), False)
                    independent.assert_called_once()
                    with self.assertRaisesRegex(RuntimeError, key):
                        with synthetic_execution():
                            run_detectors([], config, synthetic=True, enrichment=cache)
                    load.assert_called_once()
                    unavailable.assert_not_called()

    def test_synthetic_batch_limit_rotates_past_failed_probes(self):
        self.config.update(
            NewHostsDetection=0, NewOutboundDetection=0, AlertOnCustomTags=1
        )
        self.configure()
        ports = {}
        for port in range(51000, 51005):
            probe_id, packet = self.register(record={**self.record, "src_port": port})
            ports[probe_id] = port
            self.ingest("netflow", packet)
        failed_probe = min(ports)
        attempts = []

        def detector(rows, config):
            attempts.append(rows[0][2])
            if rows[0][2] == ports[failed_probe]:
                return False

        with patch(
            "src.utils.detections.CONST_SYNTHETICS_PROCESS_BATCH_SIZE", 2
        ), patch("src.utils.detections._last_synthetic_probe_id", ""), patch(
            "src.utils.detections.detect_custom_tag", side_effect=detector
        ):
            for expected_pending in (4, 2, 1):
                previous_attempts = len(attempts)
                process_data()
                self.assertEqual(len(attempts) - previous_attempts, 2)
                self.assertEqual(len(get_new_flows()), expected_pending)
        self.assertEqual(set(attempts), set(ports.values()))
        self.assertEqual(get_new_flows()[0].probe_id, failed_probe)
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(4,)]
        )

    def test_synthetic_time_budget_defers_remaining_probes_and_preserves_real_work(
        self,
    ):
        for port in (51000, 51001):
            _, packet = self.register(record={**self.record, "src_port": port})
            self.ingest("netflow", packet)
        self.ingest("netflow", packet, ("127.0.0.1", 52001))
        with patch(
            "src.utils.detections.time.monotonic", side_effect=[0, 0, 30]
        ), patch("src.utils.detections._last_synthetic_probe_id", ""), patch(
            "src.utils.detections.run_detectors"
        ) as runner, patch(
            "src.utils.detections.log_warn"
        ) as warning:
            process_data()
            self.assertEqual(runner.call_count, 2, "One real batch and one probe")
            self.assertTrue(runner.call_args.kwargs["synthetic"])
            self.assertTrue(
                any("time budget" in c.args[1] for c in warning.call_args_list)
            )
        self.assertEqual(len(get_new_flows()), 1)
        self.assertEqual(
            self.query("allflows", "SELECT COUNT(*) FROM allflows"), [(1,)]
        )
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )
        process_data()
        self.assertEqual(get_new_flows(), [])

    def test_bounded_probe_fetch_wraps_without_decoding_unselected_records(self):
        for port in (51000, 51001, 51002):
            _, packet = self.register(record={**self.record, "src_port": port})
            self.ingest("netflow", packet)
        ids = sorted(row.probe_id for row in get_new_flows())
        with closing(sqlite3.connect(self.mapping["newflows"])) as conn, conn:
            conn.execute(
                "UPDATE synthetic_newflows SET record = ? WHERE probe_id = ?",
                ("invalid-json", ids[1]),
            )
        rows = get_new_flows(synthetic_limit=2, synthetic_after=ids[1])
        self.assertEqual([row.probe_id for row in rows], [ids[2], ids[0]])
        self.assertEqual(
            self.query("newflows", "SELECT COUNT(*) FROM synthetic_newflows"), [(3,)]
        )

    def test_processor_attempts_at_most_100_probes_per_cycle(self):
        _, packet = self.register()
        self.ingest("netflow", packet)
        hour, record = self.query(
            "newflows", "SELECT sent_hour,record FROM synthetic_newflows"
        )[0]
        with closing(sqlite3.connect(self.mapping["newflows"])) as conn, conn:
            conn.executemany(
                """INSERT INTO synthetic_newflows(probe_id,sent_hour,record)
                   VALUES (?,?,?)""",
                [(f"extra-{i:03}", hour, record) for i in range(100)],
            )
        with patch("src.utils.detections._last_synthetic_probe_id", ""), patch(
            "src.utils.detections.time.monotonic", return_value=0
        ), patch("src.utils.detections.run_detectors") as runner, patch(
            "src.utils.detections.complete_probe", return_value=True
        ) as complete:
            process_data()
        self.assertEqual(runner.call_count, 100)
        self.assertEqual(complete.call_count, 100)
        self.assertEqual(
            self.query("newflows", "SELECT COUNT(*) FROM synthetic_newflows"), [(1,)]
        )

    def test_pipeline_disabled_and_failed_final_stage_do_not_ack(self):
        _, packet = self.register()
        self.ingest("netflow", packet)
        self.config.update(ScheduleProcessor=0, AlertOnCustomTags=1)
        self.configure()
        process_data()
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(0,)]
        )
        self.config["ScheduleProcessor"] = 1
        self.configure()
        for effect in (False, RuntimeError("stage failure")):
            kwargs = (
                {"return_value": effect} if effect is False else {"side_effect": effect}
            )
            with patch("src.utils.detections.detect_custom_tag", **kwargs):
                process_data()
            self.assertEqual(
                self.query("synthetics", "SELECT SUM(processed) FROM synthetics"),
                [(0,)],
            )
        with patch("src.utils.detections.detect_custom_tag") as detector:
            process_data()
            self.assertEqual(len(detector.call_args[0][0]), 1)
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )

    def test_duplicate_delivery_and_clean_disabled_complete_only_once(self):
        _, packet = self.register()
        self.config["CleanNewFlows"] = 0
        self.configure()
        self.ingest("netflow", packet)
        self.ingest("netflow", packet)
        self.assertEqual(len(get_new_flows()), 1)
        process_data()
        self.ingest("netflow", packet)
        process_data()
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(1, 1)],
        )
        self.assertEqual(get_new_flows(), [])

    def test_send_failure_is_not_counted_but_identity_is_durable(self):
        with self.assertRaises(OSError):
            self.register(callback=Mock(side_effect=OSError("UDP failed")))
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(0, 0)],
        )
        self.assertEqual(
            self.query("synthetics", "SELECT COUNT(*) FROM synthetic_probes"), [(1,)]
        )

    def test_ack_can_race_send_confirmation_without_fake_counts(self):
        def on_send(packet, addr):
            probe_id = self.query(
                "synthetics", "SELECT probe_id FROM synthetic_probes"
            )[0][0]
            self.assertTrue(complete_probe(probe_id))
            self.assertEqual(
                self.query(
                    "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
                ),
                [(0, 0)],
            )
            return len(packet)

        probe_id, _ = self.register(callback=on_send)
        self.assertEqual(
            self.query(
                "synthetics", "SELECT SUM(sent), SUM(processed) FROM synthetics"
            ),
            [(1, 1)],
        )
        self.assertFalse(complete_probe(probe_id))

    def test_historical_stages_execute_only_in_real_context(self):
        _, packet = self.register()
        self.ingest("netflow", packet)
        self.config.update(
            OfflineHostDetection=1,
            BandwidthAnomalyDetection=1,
            DeadConnectionDetection=1,
        )
        self.configure()
        contexts = []
        with patch(
            "src.utils.detections.detect_offline_hosts",
            side_effect=lambda config: contexts.append(is_synthetic()),
        ), patch(
            "src.utils.detections.detect_bandwidth_anomaly",
            side_effect=lambda config: contexts.append(is_synthetic()),
        ), patch(
            "src.utils.detections.detect_dead_connections",
            side_effect=lambda config: contexts.append(is_synthetic()),
        ):
            process_data()
        self.assertEqual(contexts, [False, False, False])
        self.assertEqual(
            self.query("synthetics", "SELECT SUM(processed) FROM synthetics"), [(1,)]
        )

    def test_historical_stages_run_once_for_empty_real_and_synthetic_batches(self):
        self.config.update(
            OfflineHostDetection=1,
            BandwidthAnomalyDetection=1,
            DeadConnectionDetection=1,
        )
        self.configure()

        calls = []
        with patch(
            "src.utils.detections.detect_offline_hosts",
            side_effect=lambda config: calls.append("offline"),
        ), patch(
            "src.utils.detections.detect_bandwidth_anomaly",
            side_effect=lambda config: calls.append("bandwidth"),
        ), patch(
            "src.utils.detections.detect_dead_connections",
            side_effect=lambda config: calls.append("dead"),
        ):
            process_data()
            self.assertEqual(calls, ["offline", "bandwidth", "dead"])

            calls.clear()
            _, packet = self.register()
            self.ingest("netflow", packet)
            process_data()
            self.assertEqual(calls, ["offline", "bandwidth", "dead"])

            calls.clear()
            self.register(record={**self.record, "src_port": 51001})
            process_data()
            self.assertEqual(calls, ["offline", "bandwidth", "dead"])

    def test_worker_schedule_ten_per_minute_protocol_toggles_and_watchdog(self):
        class ClockEvent:
            def __init__(self):
                self.now = 0
                self.waits = []

            def is_set(self):
                return self.now >= 60

            def wait(self, seconds):
                self.waits.append(seconds)
                self.now += seconds

        for changes, expected in (
            ({}, {"netflow": 10, "ipfix": 10}),
            ({"StartIpfixCollector": 0}, {"netflow": 10, "ipfix": 0}),
            ({"StartSynthetics": 0}, {"netflow": 0, "ipfix": 0}),
            ({"CollectorInitialized": 0}, {"netflow": 0, "ipfix": 0}),
        ):
            event = ClockEvent()
            with patch(
                "src.processes.synthetics.time.monotonic", side_effect=lambda: event.now
            ), patch(
                "src.processes.synthetics.get_config_settings",
                return_value={**self.config, **changes},
            ), patch(
                "src.processes.synthetics.send_probe"
            ) as sender:
                run_synthetics(event)
            sent = [call.args[0] for call in sender.call_args_list]
            self.assertEqual(
                {protocol: sent.count(protocol) for protocol in expected}, expected
            )
            self.assertEqual(event.waits, [6] * 10)
        self.assertIn("synthetics", required_processes)
        supervisor = configparser.ConfigParser()
        supervisor.read(Path("src") / "super.conf")
        self.assertEqual(
            supervisor["program:synthetics"]["command"],
            "python -m src.processes.synthetics",
        )
        self.assertEqual(supervisor["program:synthetics"]["autorestart"], "true")

    def test_api_exposes_hourly_buckets_and_failure_not_success(self):
        app = Bottle()
        setup_synthetics_routes(app)

        def request_stats():
            statuses = []
            body = b"".join(
                app(
                    {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": "/api/synthetics",
                        "SERVER_NAME": "localhost",
                        "SERVER_PORT": "80",
                        "SERVER_PROTOCOL": "HTTP/1.1",
                        "wsgi.url_scheme": "http",
                        "wsgi.input": BytesIO(),
                        "wsgi.errors": StringIO(),
                    },
                    lambda status, headers, exc_info=None: statuses.append(status),
                )
            )
            return int(statuses[0].split()[0]), json.loads(body)

        status, payload = request_stats()
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["stats"]), 200)
        with patch(
            "src.routers.synthetics.get_synthetic_stats",
            side_effect=sqlite3.OperationalError("failed"),
        ):
            status, payload = request_stats()
        self.assertEqual(status, 503)
        self.assertIn("error", payload)


if __name__ == "__main__":
    unittest.main()
