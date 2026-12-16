import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from bottle import Bottle, HeaderDict

from src.const import (
    CONST_CREATE_ALERTS_SQL,
    CONST_CREATE_ALLFLOWS_SQL,
    CONST_CREATE_IGNORELIST_SQL,
)
from src.database.core import delete_all_records
from src.database.ignorelist import (
    delete_stale_ignorelist_entries,
    get_ignorelist,
    import_ignorelists,
    initialize_ignorelist_database,
    insert_ignorelist_entry,
    update_ignorelist_activity,
)
from src.routers.ignorelist import setup_ignorelist_routes
from src.utils.tags import tag_ignorelist


class IgnorelistDirectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        database = Path(directory.name) / "direction.db"
        self.conn = sqlite3.connect(database)
        self.addCleanup(self.conn.close)
        self.conn.executescript(
            CONST_CREATE_ALLFLOWS_SQL
            + CONST_CREATE_ALERTS_SQL
            + CONST_CREATE_IGNORELIST_SQL
        )
        database_patch = patch.dict(
            "src.database.core.TABLE_DB_MAP",
            {name: str(database) for name in ("allflows", "alerts", "ignorelist")},
        )
        database_patch.start()
        self.addCleanup(database_patch.stop)
        for module in (
            "src.database.allflows",
            "src.database.alerts",
            "src.database.ignorelist",
            "src.detect.detect_new_outbound_connections",
        ):
            for name in ("log_info", "log_error"):
                logger_patch = patch(f"{module}.{name}")
                logger_patch.start()
                self.addCleanup(logger_patch.stop)

    def assert_matching_flows(self, rule, cases):
        from src.database.alerts import delete_ignorelisted_alerts
        from src.database.allflows import apply_ignorelist_entry

        self.conn.execute("DELETE FROM allflows")
        self.conn.execute("DELETE FROM alerts")
        for index, (flow, expected) in enumerate(cases):
            record = dict(
                zip(("src_ip", "dst_ip", "src_port", "dst_port", "protocol"), flow)
            )
            with self.subTest(flow=flow):
                self.assertEqual(tag_ignorelist(record, [rule]) is not None, expected)
            self.conn.execute(
                "INSERT INTO allflows (src_ip, dst_ip, src_port, dst_port, protocol) "
                "VALUES (?, ?, ?, ?, ?)",
                flow,
            )
            self.conn.execute(
                "INSERT INTO alerts (id, ip_address, flow) VALUES (?, ?, ?)",
                (str(index), flow[0], json.dumps(flow)),
            )
        self.conn.commit()
        expected_count = sum(expected for _, expected in cases)
        self.assertEqual(apply_ignorelist_entry(*rule), expected_count)
        for flow, expected in cases:
            tag = self.conn.execute(
                "SELECT tags FROM allflows WHERE src_ip = ? AND dst_ip = ? "
                "AND src_port = ? AND dst_port = ? AND protocol = ?",
                flow,
            ).fetchone()[0]
            with self.subTest(stored_flow=flow):
                self.assertEqual(bool(tag), expected)
        self.assertEqual(delete_ignorelisted_alerts(*rule), expected_count)
        self.assertEqual(
            {row[0] for row in self.conn.execute("SELECT id FROM alerts")},
            {str(index) for index, (_, expected) in enumerate(cases) if not expected},
        )

    def test_service_port_is_bound_to_destination_host_in_both_directions(self):
        for protocol in (6, 17):
            with self.subTest(protocol=protocol):
                self.assert_matching_flows(
                    ("direction", "10.4.60.13", "10.4.20.13", 5555, protocol),
                    [
                        (("10.4.60.13", "10.4.20.13", 51000, 5555, protocol), True),
                        (("10.4.20.13", "10.4.60.13", 5555, 51000, protocol), True),
                        (("10.4.20.13", "10.4.60.13", 52000, 5555, protocol), False),
                        (("10.4.60.13", "10.4.20.13", 5555, 52000, protocol), False),
                        (("10.4.60.13", "10.4.20.13", 51000, 5556, protocol), False),
                        (("10.4.60.13", "10.4.20.14", 51000, 5555, protocol), False),
                        (("10.4.60.13", "10.4.20.13", 51000, 5555, 1), False),
                    ],
                )

    def test_wildcards_preserve_endpoint_and_service_port_pairing(self):
        cases = [
            (("10.4.60.13", "10.4.20.13", 51000, 5555, 6), True),
            (("10.4.20.13", "10.4.60.13", 5555, 51000, 6), True),
            (("10.4.20.13", "10.4.60.13", 52000, 5555, 6), False),
            (("10.4.60.13", "10.4.20.13", 5555, 52000, 6), False),
        ]
        for src, dst in (("*", "10.4.20.13"), ("10.4.60.13", "*")):
            with self.subTest(src=src, dst=dst):
                self.assert_matching_flows(("wildcard", src, dst, 5555, "*"), cases)
        self.assert_matching_flows(
            ("any-service", "10.4.60.13", "10.4.20.13", "*", "*"),
            [(flow, True) for flow, _ in cases]
            + [(("10.4.60.13", "10.4.20.14", 51000, 5555, 6), False)],
        )
        self.assert_matching_flows(
            ("any-host", "*", "*", 5555, 6),
            [(flow, True) for flow, _ in cases]
            + [(("10.4.60.13", "10.4.20.13", 51000, 5556, 6), False)],
        )

    def test_same_host_rule_does_not_match_unrelated_peer(self):
        self.assert_matching_flows(
            ("same-host", "10.4.60.13", "10.4.60.13", 5555, 6),
            [
                (("10.4.60.13", "10.4.60.13", 51000, 5555, 6), True),
                (("10.4.60.13", "10.4.20.13", 51000, 5555, 6), False),
            ],
        )

    def test_exposed_server_action_allows_any_source_in_both_flow_directions(self):
        for protocol in (6, 17):
            for src, dst, sport, dport in (
                ("203.0.113.1", "10.4.20.13", 51000, 5555),
                ("10.4.20.13", "203.0.113.1", 5555, 51000),
            ):
                with self.subTest(protocol=protocol, src=src), patch(
                    "src.database.configuration.get_config_settings",
                    return_value={"LocalNetworks": '[{"cidr": "10.4.0.0/16"}]'},
                ):
                    self.conn.execute("DELETE FROM ignorelist")
                    self.conn.commit()
                    self.assertTrue(
                        insert_ignorelist_entry(
                            "LocalServerExposed",
                            src,
                            dst,
                            dport,
                            protocol,
                            src_port=sport,
                        )
                    )
                    entries = get_ignorelist()
                    self.assertEqual(len(entries), 1)
                    rule = entries[0]
                    self.assertEqual(rule[1:], ("*", "10.4.20.13", 5555, protocol))
                    self.assert_matching_flows(
                        rule,
                        [
                            (
                                ("203.0.113.1", "10.4.20.13", 51000, 5555, protocol),
                                True,
                            ),
                            (
                                ("203.0.113.2", "10.4.20.13", 52000, 5555, protocol),
                                True,
                            ),
                            (
                                ("10.4.20.13", "203.0.113.2", 5555, 52000, protocol),
                                True,
                            ),
                            (
                                ("10.4.20.13", "203.0.113.2", 52000, 5555, protocol),
                                False,
                            ),
                            (
                                ("203.0.113.2", "10.4.20.14", 52000, 5555, protocol),
                                False,
                            ),
                            (
                                ("203.0.113.2", "10.4.20.13", 52000, 5556, protocol),
                                False,
                            ),
                            (("203.0.113.2", "10.4.20.13", 52000, 5555, 1), False),
                        ],
                    )

    def test_exposed_server_action_clears_matching_alerts_when_rule_already_exists(
        self,
    ):
        flows = [
            ("203.0.113.1", "10.4.20.13", 51000, 5555, 6),
            ("203.0.113.2", "10.4.20.13", 52000, 5555, 6),
            ("10.4.20.13", "203.0.113.3", 5555, 53000, 6),
            ("203.0.113.2", "10.4.20.14", 52000, 5555, 6),
            ("203.0.113.2", "10.4.20.13", 52000, 5556, 6),
            ("203.0.113.2", "10.4.20.13", 52000, 5555, 17),
            ("10.4.20.13", "203.0.113.2", 52000, 5555, 6),
        ]
        with patch(
            "src.database.configuration.get_config_settings",
            return_value={"LocalNetworks": '[{"cidr": "10.4.0.0/16"}]'},
        ):
            for attempt in range(2):
                with self.subTest(existing_rule=bool(attempt)):
                    self.conn.execute("DELETE FROM alerts")
                    self.conn.execute("DELETE FROM allflows")
                    self.conn.executemany(
                        "INSERT INTO alerts (id, ip_address, flow) VALUES (?, ?, ?)",
                        [
                            (str(index), flow[0], json.dumps(flow))
                            for index, flow in enumerate(flows)
                        ],
                    )
                    self.conn.executemany(
                        "INSERT INTO allflows "
                        "(src_ip, dst_ip, src_port, dst_port, protocol) "
                        "VALUES (?, ?, ?, ?, ?)",
                        flows,
                    )
                    self.conn.commit()
                    self.assertTrue(
                        insert_ignorelist_entry(
                            "LocalServerExposed",
                            flows[0][0],
                            flows[0][1],
                            flows[0][3],
                            flows[0][4],
                            src_port=flows[0][2],
                        )
                    )
                    self.assertEqual(len(get_ignorelist()), 1)
                    self.assertEqual(
                        {row[0] for row in self.conn.execute("SELECT id FROM alerts")},
                        {"3", "4", "5", "6"},
                    )
                    self.assertEqual(
                        self.conn.execute(
                            "SELECT COUNT(*) FROM allflows WHERE tags IS NOT NULL "
                            "AND tags != ''"
                        ).fetchone()[0],
                        3,
                    )

    def test_reverse_initiation_reaches_outbound_detection_but_allowed_flow_does_not(
        self,
    ):
        from src.utils.detections import run_detectors

        rule = ("direction", "10.4.60.13", "10.4.20.13", 5555, 6)
        rows = []
        for src, dst, sport, dport in (
            ("10.4.60.13", "10.4.20.13", 51000, 5555),
            ("10.4.20.13", "10.4.60.13", 5555, 51000),
            ("10.4.20.13", "10.4.60.13", 52000, 5555),
            ("10.4.60.13", "10.4.20.13", 5555, 52000),
        ):
            record = dict(
                src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, protocol=6
            )
            rows.append(
                [
                    src,
                    dst,
                    sport,
                    dport,
                    6,
                    1,
                    100,
                    None,
                    None,
                    None,
                    1,
                    tag_ignorelist(record, [rule]) or "",
                ]
            )
        with patch("src.detect.detect_new_outbound_connections.handle_alert") as alert:
            run_detectors(
                rows,
                {
                    "LocalNetworks": '[{"cidr": "10.4.0.0/16"}]',
                    "NewOutboundDetection": 1,
                },
            )
        alert.assert_called_once()
        self.assertEqual(
            alert.call_args.args[-1],
            "10.4.20.13_10.4.60.13_6_5555_NewOutboundDetection",
        )


class IgnorelistPortTests(unittest.TestCase):
    def setUp(self):
        self.app = Bottle()
        setup_ignorelist_routes(self.app)
        self.payload = {
            "ignorelist_id": "IgnoreList_10.4.60.13_10.4.20.17_1_0_NewOutboundDetection_Flow",
            "src_ip": "10.4.60.13",
            "dst_ip": "10.4.20.17",
            "dst_port": 0,
            "protocol": 1,
        }
        for target in (
            "src.routers.ignorelist.log_info",
            "src.routers.ignorelist.log_error",
            "src.database.ignorelist.log_info",
            "src.database.ignorelist.log_error",
            "src.database.allflows.log_info",
            "src.database.allflows.log_error",
            "src.database.alerts.log_info",
            "src.database.alerts.log_error",
        ):
            logger_patch = patch(target)
            logger_patch.start()
            self.addCleanup(logger_patch.stop)

    def request(self, payload, method="POST"):
        encoded = json.dumps(payload).encode()
        statuses = []
        body = b"".join(
            self.app(
                {
                    "REQUEST_METHOD": method,
                    "PATH_INFO": "/api/ignorelist",
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "CONTENT_TYPE": "application/json",
                    "CONTENT_LENGTH": str(len(encoded)),
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(encoded),
                    "wsgi.errors": BytesIO(),
                },
                lambda status, headers, exc_info=None: statuses.append(status),
            )
        )
        return int(statuses[0].split()[0]), json.loads(body)

    def test_valid_ports_are_normalized_without_losing_zero(self):
        for port, expected in [
            (0, 0),
            ("0", 0),
            (443, 443),
            ("443", 443),
            (65535, 65535),
            ("65535", 65535),
            ("*", "*"),
        ]:
            with self.subTest(port=port), patch(
                "src.routers.ignorelist.insert_ignorelist_entry", return_value=True
            ) as insert:
                status, body = self.request(dict(self.payload, dst_port=port))
                self.assertEqual(status, 200)
                self.assertEqual(body["message"], "IgnoreList entry added successfully")
                insert.assert_called_once_with(
                    self.payload["ignorelist_id"],
                    self.payload["src_ip"],
                    self.payload["dst_ip"],
                    expected,
                    1,
                    src_port=None,
                )

    def test_zero_port_is_not_protocol_specific(self):
        for protocol in (0, 1, 6, 17, 58):
            with self.subTest(protocol=protocol), patch(
                "src.routers.ignorelist.insert_ignorelist_entry", return_value=True
            ) as insert:
                status, _ = self.request(
                    dict(self.payload, protocol=protocol, src_port=0)
                )
                self.assertEqual(status, 200)
                insert.assert_called_once_with(
                    self.payload["ignorelist_id"],
                    self.payload["src_ip"],
                    self.payload["dst_ip"],
                    0,
                    protocol,
                    src_port=0,
                )

    def test_missing_fields_are_rejected_with_correct_field_name(self):
        for field in self.payload:
            for value in (None, ""):
                with self.subTest(field=field, value=value), patch(
                    "src.routers.ignorelist.insert_ignorelist_entry"
                ) as insert:
                    status, body = self.request(dict(self.payload, **{field: value}))
                    self.assertEqual(status, 400)
                    self.assertIn("protocol", body["error"])
                    self.assertNotIn("dst_protocol", body["error"])
                    insert.assert_not_called()
            with self.subTest(field=field, missing=True), patch(
                "src.routers.ignorelist.insert_ignorelist_entry"
            ) as insert:
                payload = dict(self.payload)
                del payload[field]
                status, _ = self.request(payload)
                self.assertEqual(status, 400)
                insert.assert_not_called()

    def test_invalid_ports_are_rejected(self):
        for port in (
            -1,
            65536,
            "-1",
            "65536",
            "abc",
            " ",
            "1.5",
            1.5,
            0.0,
            True,
            False,
            [],
            {},
        ):
            with self.subTest(port=port), patch(
                "src.routers.ignorelist.insert_ignorelist_entry"
            ) as insert:
                status, body = self.request(dict(self.payload, dst_port=port))
                self.assertEqual(status, 400)
                self.assertIn("dst_port", body["error"])
                insert.assert_not_called()

    def test_json_body_must_be_an_object(self):
        for payload in (None, [], "invalid", 0):
            with self.subTest(payload=payload), patch(
                "src.routers.ignorelist.insert_ignorelist_entry"
            ) as insert:
                status, body = self.request(payload)
                self.assertEqual(status, 400)
                self.assertIn("error", body)
                insert.assert_not_called()

    def test_zero_is_persisted_and_matches_existing_and_future_flows(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "ignorelist-test.db"
            conn = sqlite3.connect(database)
            try:
                conn.executescript(
                    CONST_CREATE_IGNORELIST_SQL
                    + CONST_CREATE_ALLFLOWS_SQL
                    + CONST_CREATE_ALERTS_SQL
                )
                flows = [
                    ("10.4.60.13", "10.4.20.17", 1000, 0, 1),
                    ("10.4.60.13", "10.4.20.17", 1000, 8, 1),
                    ("10.4.60.13", "10.4.20.17", 1000, 0, 6),
                    ("10.4.60.13", "10.4.20.18", 1000, 0, 1),
                ]
                conn.executemany(
                    "INSERT INTO allflows (src_ip, dst_ip, src_port, dst_port, protocol) "
                    "VALUES (?, ?, ?, ?, ?)",
                    flows,
                )
                conn.executemany(
                    "INSERT INTO alerts (id, ip_address, flow) VALUES (?, ?, ?)",
                    [
                        (str(index), flow[0], json.dumps(flow))
                        for index, flow in enumerate(flows)
                    ],
                )
                conn.commit()
                with patch.dict(
                    "src.database.core.TABLE_DB_MAP",
                    {
                        name: str(database)
                        for name in ("ignorelist", "allflows", "alerts")
                    },
                ):
                    status, _ = self.request(self.payload)
                    self.assertEqual(status, 200)
                    entries = get_ignorelist()
                    self.assertEqual(len(entries), 1)
                    self.assertEqual(entries[0][3:], (0, 1))
                    self.assertIn("DstPort:0_Protocol:1", entries[0][0])
                    status, body = self.request(None, method="GET")
                    self.assertEqual(status, 200)
                    self.assertEqual(body[0]["dst_port"], 0)
                    for index, flow in enumerate(flows):
                        record = dict(
                            zip(
                                (
                                    "src_ip",
                                    "dst_ip",
                                    "src_port",
                                    "dst_port",
                                    "protocol",
                                ),
                                flow,
                            )
                        )
                        tag = tag_ignorelist(record, entries)
                        self.assertEqual(tag is not None, index == 0)
                        stored_tag = conn.execute(
                            "SELECT tags FROM allflows WHERE src_ip = ? AND dst_ip = ? "
                            "AND src_port = ? AND dst_port = ? AND protocol = ?",
                            flow,
                        ).fetchone()[0]
                        self.assertEqual(bool(stored_tag), index == 0)
                    remaining = {
                        row[0] for row in conn.execute("SELECT id FROM alerts")
                    }
                    self.assertEqual(remaining, {"1", "2", "3"})
            finally:
                conn.close()


class IgnorelistConditionalGetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "ignorelist.db"
        self.conn = sqlite3.connect(self.database)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(CONST_CREATE_IGNORELIST_SQL)
        database_patch = patch.dict(
            "src.database.core.TABLE_DB_MAP", {"ignorelist": str(self.database)}
        )
        database_patch.start()
        self.addCleanup(database_patch.stop)
        for module in (
            "src.database.ignorelist",
            "src.routers.ignorelist",
            "src.database.core",
        ):
            for name in ("log_info", "log_error"):
                logger_patch = patch(f"{module}.{name}")
                logger_patch.start()
                self.addCleanup(logger_patch.stop)
        self.app = Bottle()
        setup_ignorelist_routes(self.app)

    def request(self, method="GET", path="/api/ignorelist", payload=None, etag=None):
        encoded = b"" if payload is None else json.dumps(payload).encode()
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(encoded)),
            "wsgi.url_scheme": "http",
            "wsgi.input": BytesIO(encoded),
            "wsgi.errors": BytesIO(),
        }
        if etag is not None:
            environ["HTTP_IF_NONE_MATCH"] = etag
        result = []
        body = b"".join(
            self.app(
                environ,
                lambda status, headers, exc_info=None: result.append(
                    (int(status.split()[0]), HeaderDict(headers))
                ),
            )
        )
        return result[0][0], result[0][1], body

    def insert_entry(self, identifier="rule"):
        self.conn.execute(
            """INSERT INTO ignorelist (
                ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                ignorelist_dst_port, ignorelist_protocol, ignorelist_added
            ) VALUES (?, '10.0.0.1', '10.0.0.2', 443, 6, '2026-11-23 10:00:00')""",
            (identifier,),
        )
        self.conn.commit()

    def test_initial_get_returns_array_and_stable_etag(self):
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), [])
        self.assertRegex(headers["ETag"], r'^"ignorelist-[0-9a-f]{64}"$')
        self.insert_entry()
        status, headers, body = self.request(etag=headers["ETag"])
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body),
            [
                {
                    "ignorelist_id": "rule",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "dst_port": 443,
                    "protocol": 6,
                    "added": "2026-11-23 10:00:00",
                }
            ],
        )
        self.assertEqual(self.request(), (status, headers, body))

    def test_matching_etag_skips_list_query_and_serialization(self):
        for populated in (False, True):
            if populated:
                self.insert_entry()
            etag = self.request()[1]["ETag"]
            for validator in (etag, "W/" + etag, f'"old", W/{etag}', "*"):
                with self.subTest(populated=populated, validator=validator):
                    conn = sqlite3.connect(self.database)
                    statements = []
                    conn.set_trace_callback(statements.append)
                    with patch(
                        "src.database.ignorelist.connect_to_db", return_value=conn
                    ), patch("src.routers.ignorelist.json.dumps") as serialize:
                        status, headers, body = self.request(etag=validator)
                    self.assertEqual(status, 304)
                    self.assertEqual(headers["ETag"], etag)
                    self.assertEqual(body, b"")
                    serialize.assert_not_called()
                    selects = [
                        sql
                        for sql in statements
                        if sql.lstrip().upper().startswith("SELECT")
                    ]
                    self.assertEqual(
                        selects, ["SELECT token FROM ignorelist_revision WHERE id = 1"]
                    )

    def test_add_edit_and_delete_last_entry_invalidate_etag(self):
        etag = self.request()[1]["ETag"]
        with patch("src.database.ignorelist.apply_ignorelist_entry"), patch(
            "src.database.ignorelist.delete_ignorelisted_alerts"
        ):
            status, _, _ = self.request(
                method="POST",
                payload={
                    "ignorelist_id": "new-rule",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "dst_port": 443,
                    "protocol": 6,
                },
            )
        self.assertEqual(status, 200)
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        identifier = json.loads(body)[0]["ignorelist_id"]
        etag = headers["ETag"]
        self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 80")
        self.conn.commit()
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body)[0]["dst_port"], 80)
        etag = headers["ETag"]
        self.assertEqual(
            self.request(method="DELETE", path=f"/api/ignorelist/{identifier}")[0],
            200,
        )
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body), [])

    def test_import_bulk_delete_and_disable_invalidate_etag(self):
        etag = self.request()[1]["ETag"]
        import_ignorelists(
            {
                "IgnoreListEntries": json.dumps(
                    [
                        ["one", "*", "10.0.0.1", 53, 17],
                        ["two", "*", "10.0.0.2", 53, 17],
                    ]
                )
            }
        )
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(len(json.loads(body)), 2)
        etag = headers["ETag"]
        self.conn.execute(
            "UPDATE ignorelist SET ignorelist_enabled = 0 WHERE ignorelist_id = 'one'"
        )
        self.conn.commit()
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(len(json.loads(body)), 1)
        etag = headers["ETag"]
        delete_all_records("ignorelist")
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body), [])

    def test_stale_cleanup_invalidates_etag(self):
        self.insert_entry()
        etag = self.request()[1]["ETag"]
        self.assertEqual(delete_stale_ignorelist_entries(), 1)
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body), [])

    def test_activity_updates_preserve_etag_and_expand_observed_time_range(self):
        self.insert_entry()
        self.insert_entry("disabled")
        self.conn.execute(
            "UPDATE ignorelist SET ignorelist_enabled = 0 WHERE ignorelist_id = 'disabled'"
        )
        self.conn.commit()
        etag = self.request()[1]["ETag"]
        for first, last in (
            ("2026-11-20 10:00:00", "2026-11-20 11:00:00"),
            ("2026-11-19 10:00:00", "2026-11-19 11:00:00"),
            ("2026-11-21 10:00:00", "2026-11-21 11:00:00"),
        ):
            update_ignorelist_activity(
                {
                    identifier: (first, last, 2, 5, 700)
                    for identifier in ("rule", "disabled", "gone")
                }
            )
            status, headers, body = self.request(etag=etag)
            self.assertEqual((status, headers["ETag"], body), (304, etag, b""))
        self.assertEqual(
            self.conn.execute(
                "SELECT ignorelist_id, first_seen, last_seen, times_seen, packets, bytes "
                "FROM ignorelist "
                "ORDER BY ignorelist_id"
            ).fetchall(),
            [
                ("disabled", None, None, 0, 0, 0),
                ("rule", "2026-11-19 10:00:00", "2026-11-21 11:00:00", 6, 15, 2100),
            ],
        )

    def test_ip_details_return_stored_rule_activity_and_counters(self):
        self.insert_entry()
        path = "/api/ignorelist/ip/10.0.0.1"
        status, _, body = self.request(path=path)
        self.assertEqual(status, 200)
        entry = json.loads(body)[0]
        self.assertEqual(
            (entry["times_seen"], entry["packets"], entry["bytes"]), (0, 0, 0)
        )
        update_ignorelist_activity(
            {"rule": ("2026-11-20 10:00:00", "2026-11-21 11:00:00", 2, 7, 800)}
        )
        status, _, body = self.request(path=path)
        self.assertEqual(status, 200)
        entry = json.loads(body)[0]
        self.assertEqual(
            (entry["times_seen"], entry["packets"], entry["bytes"]), (2, 7, 800)
        )
        self.assertEqual(entry["first_seen"], "2026-11-20 10:00:00")
        self.assertEqual(entry["last_seen"], "2026-11-21 11:00:00")

    def test_revision_rolls_back_with_policy_and_survives_schema_reinitialization(self):
        self.insert_entry()
        original = self.request()
        self.conn.execute("DELETE FROM ignorelist")
        uncommitted_token = self.conn.execute(
            "SELECT token FROM ignorelist_revision WHERE id = 1"
        ).fetchone()[0]
        self.assertNotEqual(f'"ignorelist-{uncommitted_token}"', original[1]["ETag"])
        self.assertEqual(self.request(), original)
        self.conn.rollback()
        self.conn.executescript(CONST_CREATE_IGNORELIST_SQL)
        self.assertEqual(self.request(), original)

    def test_existing_database_upgrade_preserves_entries_and_tracks_edits(self):
        self.insert_entry()
        self.conn.executescript(
            """
            DROP TRIGGER ignorelist_revision_insert;
            DROP TRIGGER ignorelist_revision_update;
            DROP TRIGGER ignorelist_revision_delete;
            DROP TABLE ignorelist_revision;
        """
        )
        self.conn.executescript(CONST_CREATE_IGNORELIST_SQL)
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)[0]["ignorelist_id"], "rule")
        etag = headers["ETag"]
        self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 80")
        self.conn.commit()
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body)[0]["dst_port"], 80)

    def test_legacy_schema_upgrade_preserves_rules_without_backfilling_activity(self):
        for existing_timestamps in (False, True):
            with self.subTest(existing_timestamps=existing_timestamps):
                extra_columns = (
                    ", first_seen TEXT, last_seen TEXT" if existing_timestamps else ""
                )
                self.conn.executescript(
                    f"""
                    DROP TABLE ignorelist;
                    CREATE TABLE ignorelist (
                        ignorelist_id TEXT PRIMARY KEY,
                        ignorelist_src_ip TEXT,
                        ignorelist_dst_ip TEXT,
                        ignorelist_dst_port INTEGER,
                        ignorelist_protocol INTEGER,
                        ignorelist_insert_date TEXT,
                        ignorelist_enabled INTEGER DEFAULT 1,
                        ignorelist_description TEXT,
                        ignorelist_added TEXT
                        {extra_columns}
                    );
                    CREATE TRIGGER ignorelist_revision_update
                    AFTER UPDATE ON ignorelist
                    BEGIN
                        UPDATE ignorelist_revision
                        SET token = lower(hex(randomblob(32))) WHERE id = 1;
                    END;
                    """
                )
                self.insert_entry()
                expected_first = "2026-11-20 10:00:00" if existing_timestamps else None
                expected_last = "2026-11-21 11:00:00" if existing_timestamps else None
                if existing_timestamps:
                    self.conn.execute(
                        "UPDATE ignorelist SET first_seen = ?, last_seen = ?",
                        (expected_first, expected_last),
                    )
                    self.conn.commit()
                policy = self.request()
                status, _, body = self.request(path="/api/ignorelist/ip/10.0.0.1")
                self.assertEqual(status, 500)
                self.assertIn("error", json.loads(body))
                with self.assertRaisesRegex(sqlite3.OperationalError, "no such column"):
                    update_ignorelist_activity(
                        {
                            "rule": (
                                "2026-12-01 10:00:00",
                                "2026-12-01 11:00:00",
                                1,
                                2,
                                200,
                            )
                        }
                    )

                legacy_columns = self.conn.execute(
                    "PRAGMA table_info(ignorelist)"
                ).fetchall()
                with patch(
                    "src.database.ignorelist.CONST_CREATE_IGNORELIST_UPDATE_TRIGGER_SQL",
                    "invalid trigger SQL",
                ), self.assertRaises(sqlite3.OperationalError):
                    initialize_ignorelist_database()
                self.assertEqual(
                    self.conn.execute("PRAGMA table_info(ignorelist)").fetchall(),
                    legacy_columns,
                )
                self.assertEqual(self.request(), policy)

                initialize_ignorelist_database()
                self.assertEqual(self.request(), policy)
                self.assertEqual(
                    self.conn.execute(
                        "SELECT first_seen, last_seen, times_seen, packets, bytes "
                        "FROM ignorelist"
                    ).fetchall(),
                    [(expected_first, expected_last, 0, 0, 0)],
                )
                status, _, body = self.request(path="/api/ignorelist/ip/10.0.0.1")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)[0]["id"], "rule")
                self.assertEqual(self.request(path="/api/ignorelist/stale")[0], 200)
                update_ignorelist_activity(
                    {"rule": ("2026-12-01 10:00:00", "2026-12-01 11:00:00", 1, 2, 200)}
                )
                self.assertEqual(self.request(), policy)
                stored_activity = self.conn.execute(
                    "SELECT first_seen, last_seen, times_seen, packets, bytes FROM ignorelist"
                ).fetchall()
                initialize_ignorelist_database()
                self.assertEqual(
                    self.conn.execute(
                        "SELECT first_seen, last_seen, times_seen, packets, bytes FROM ignorelist"
                    ).fetchall(),
                    stored_activity,
                )
                self.assertEqual(self.request(), policy)
                self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 80")
                self.conn.commit()
                self.assertNotEqual(self.request()[1]["ETag"], policy[1]["ETag"])

    def test_host_details_database_failure_returns_error_not_empty_success(self):
        with patch("src.database.ignorelist.connect_to_db", return_value=None):
            status, _, body = self.request(path="/api/ignorelist/ip/10.0.0.1")
        self.assertEqual(status, 500)
        self.assertIn("error", json.loads(body))

    def test_restored_database_does_not_repeat_future_tokens(self):
        self.insert_entry()
        backup = sqlite3.connect(":memory:")
        try:
            self.conn.backup(backup)
            self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 80")
            self.conn.commit()
            discarded_etag = self.request()[1]["ETag"]
            backup.backup(self.conn)
            self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 8080")
            self.conn.commit()
            status, headers, body = self.request(etag=discarded_etag)
            self.assertEqual(status, 200)
            self.assertNotEqual(headers["ETag"], discarded_etag)
            self.assertEqual(json.loads(body)[0]["dst_port"], 8080)
        finally:
            backup.close()

    def test_concurrent_edit_keeps_list_and_etag_in_same_snapshot(self):
        self.insert_entry()
        original = self.request()
        reader = sqlite3.connect(self.database)
        writes = []

        def edit_before_list_read(sql):
            if "SELECT ignorelist_id" in sql:
                self.conn.execute("UPDATE ignorelist SET ignorelist_dst_port = 80")
                self.conn.commit()
                writes.append(True)

        reader.set_trace_callback(edit_before_list_read)
        with patch("src.database.ignorelist.connect_to_db", return_value=reader):
            status, headers, body = self.request(etag='"outdated"')
        self.assertEqual(writes, [True])
        self.assertEqual((status, headers, body), original)
        status, headers, body = self.request(etag=original[1]["ETag"])
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], original[1]["ETag"])
        self.assertEqual(json.loads(body)[0]["dst_port"], 80)

    def test_unavailable_revision_returns_error_not_not_modified(self):
        self.conn.execute("DELETE FROM ignorelist_revision")
        self.conn.commit()
        status, headers, body = self.request(etag="*")
        self.assertEqual(status, 500)
        self.assertNotIn("ETag", headers)
        self.assertIn("error", json.loads(body))


class StaleIgnorelistTests(unittest.TestCase):
    def setUp(self):
        for target in (
            "src.database.ignorelist.log_error",
            "src.database.ignorelist.log_info",
            "src.routers.ignorelist.log_error",
            "src.routers.ignorelist.log_info",
        ):
            logger_patch = patch(target)
            logger_patch.start()
            self.addCleanup(logger_patch.stop)

    def request_preview(self):
        app = Bottle()
        setup_ignorelist_routes(app)
        statuses = []
        body = b"".join(
            app(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/api/ignorelist/stale",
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

    def test_cleanup_uses_rule_activity_not_retained_flow_tags(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
            entries_path = Path(directory) / "ignorelist.db"
            flows_path = Path(directory) / "flows.db"
            entries = sqlite3.connect(entries_path)
            flows = sqlite3.connect(flows_path)
            cleanup.callback(entries.close)
            cleanup.callback(flows.close)
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
            identifiers = ("old", "recent", "invalid", "unknown", "unseen")
            entries.executemany(
                "INSERT INTO ignorelist (ignorelist_id) VALUES (?)",
                [(name,) for name in identifiers],
            )
            flows.executemany(
                "INSERT INTO allflows VALUES (?, ?)",
                [
                    ("IgnoreList_old", "2099-01-01 00:00:00"),
                    ("IgnoreList_recent", "2000-01-01 00:00:00"),
                    ("IgnoreList_unknown", "2099-01-01 00:00:00"),
                ],
            )
            entries.executemany(
                "UPDATE ignorelist SET last_seen = ? WHERE ignorelist_id = ?",
                [
                    ("2002-01-01 00:00:00", "old"),
                    ("2099-01-01 00:00:00", "recent"),
                    ("invalid", "invalid"),
                ],
            )
            entries.commit()
            flows.commit()
            with patch.dict(
                "src.database.core.TABLE_DB_MAP",
                {"ignorelist": str(entries_path), "allflows": str(flows_path)},
            ):
                status, body = self.request_preview()
                self.assertEqual(status, 200)
                self.assertEqual(
                    [
                        (row["ignorelist_id"], row["last_seen"], row["reason"])
                        for row in body
                    ],
                    [
                        ("old", "2002-01-01 00:00:00", "inactive"),
                        ("unknown", None, "unknown_last_seen"),
                        ("unseen", None, "unknown_last_seen"),
                    ],
                )
                self.assertEqual(delete_stale_ignorelist_entries(), 3)
                self.assertEqual(
                    {
                        row[0]
                        for row in entries.execute(
                            "SELECT ignorelist_id FROM ignorelist"
                        )
                    },
                    {"recent", "invalid"},
                )

    def test_preview_returns_cleanup_candidates_without_mutating_history_or_policy(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
            entries_path = Path(directory) / "ignorelist.db"
            flows_path = Path(directory) / "flows.db"
            entries = sqlite3.connect(entries_path)
            flows = sqlite3.connect(flows_path)
            cleanup.callback(entries.close)
            cleanup.callback(flows.close)
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
            identifiers = (
                "old",
                "unseen",
                "unknown",
                "recent",
                "invalid",
                "prefix",
                "prefix_long",
            )
            entries.executemany(
                """INSERT INTO ignorelist (
                    ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                    ignorelist_dst_port, ignorelist_protocol, ignorelist_enabled,
                    ignorelist_added, ignorelist_insert_date
                ) VALUES (?, '10.0.20.4', '*', 0, 1, ?, NULL, '2026-10-01 08:00:00')""",
                [(name, 0 if name == "old" else 1) for name in identifiers],
            )
            for identifier, modifier in (
                ("old", "-31 days"),
                ("prefix", "-40 days"),
                ("recent", "-1 day"),
                ("prefix_long", "-1 day"),
            ):
                entries.execute(
                    "UPDATE ignorelist SET last_seen = datetime('now', 'localtime', ?) "
                    "WHERE ignorelist_id = ?",
                    (modifier, identifier),
                )
            entries.execute(
                "UPDATE ignorelist SET last_seen = 'invalid' WHERE ignorelist_id = 'invalid'"
            )
            entries.execute(
                "UPDATE ignorelist SET times_seen = 4, packets = 10, bytes = 500 "
                "WHERE ignorelist_id = 'old'"
            )
            flows.executemany(
                "INSERT INTO allflows VALUES (?, ?)",
                [
                    ("IgnoreList_old", "2099-01-01 00:00:00"),
                    ("IgnoreList_recent", "2000-01-01 00:00:00"),
                ],
            )
            entries.commit()
            flows.commit()
            original_entries = entries.execute("SELECT * FROM ignorelist").fetchall()
            original_flows = flows.execute("SELECT * FROM allflows").fetchall()
            revision = entries.execute(
                "SELECT token FROM ignorelist_revision"
            ).fetchone()
            with patch.dict(
                "src.database.core.TABLE_DB_MAP",
                {
                    "ignorelist": str(entries_path),
                    "allflows": str(flows_path),
                },
            ):
                status, body = self.request_preview()
                self.assertEqual(status, 200)
                by_id = {row["ignorelist_id"]: row for row in body}
                self.assertEqual(list(by_id), ["old", "prefix", "unknown", "unseen"])
                self.assertEqual(
                    by_id["old"],
                    {
                        "ignorelist_id": "old",
                        "src_ip": "10.0.20.4",
                        "dst_ip": "*",
                        "dst_port": 0,
                        "protocol": 1,
                        "enabled": 0,
                        "added": "2026-10-01 08:00:00",
                        "last_seen": entries.execute(
                            "SELECT last_seen FROM ignorelist WHERE ignorelist_id = 'old'"
                        ).fetchone()[0],
                        "reason": "inactive",
                        "times_seen": 4,
                        "packets": 10,
                        "bytes": 500,
                    },
                )
                self.assertEqual(by_id["unknown"]["reason"], "unknown_last_seen")
                self.assertEqual(by_id["unseen"]["reason"], "unknown_last_seen")
                self.assertIsNone(by_id["unknown"]["last_seen"])
                self.assertIsNone(by_id["unseen"]["last_seen"])
                self.assertEqual(
                    entries.execute("SELECT * FROM ignorelist").fetchall(),
                    original_entries,
                )
                self.assertEqual(
                    flows.execute("SELECT * FROM allflows").fetchall(), original_flows
                )
                self.assertEqual(
                    entries.execute("SELECT token FROM ignorelist_revision").fetchone(),
                    revision,
                )
                self.assertEqual(delete_stale_ignorelist_entries(), len(body))
                remaining = {
                    row[0]
                    for row in entries.execute("SELECT ignorelist_id FROM ignorelist")
                }
                self.assertEqual(remaining, set(identifiers) - set(by_id))
                self.assertEqual(self.request_preview(), (200, []))

    def test_preview_database_failures_are_errors_not_empty_success(self):
        with patch("src.database.ignorelist.connect_to_db", return_value=None):
            status, body = self.request_preview()
        self.assertEqual(status, 500)
        self.assertIn("error", body)
        with tempfile.TemporaryDirectory() as directory:
            entries_path = Path(directory) / "ignorelist.db"
            with sqlite3.connect(entries_path) as conn:
                conn.execute("CREATE TABLE ignorelist (ignorelist_id TEXT)")
            conn.close()
            with patch.dict(
                "src.database.core.TABLE_DB_MAP", {"ignorelist": str(entries_path)}
            ):
                status, body = self.request_preview()
            self.assertEqual(status, 500)
            self.assertIn("error", body)

    def test_cleanup_keeps_exact_30_day_boundary_and_recent_activity(self):
        with ExitStack() as cleanup:
            entries = sqlite3.connect(":memory:")
            cleanup.callback(entries.close)
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            clock = sqlite3.connect(":memory:")
            cleanup.callback(clock.close)
            now = clock.execute(
                "SELECT datetime('2026-12-01 10:00:00', 'utc')"
            ).fetchone()[0]

            def frozen_datetime(*args):
                args = args or ("now",)
                values = [now if value == "now" else value for value in args]
                return clock.execute(
                    f"SELECT datetime({','.join('?' for _ in values)})", values
                ).fetchone()[0]

            # Freeze only 'now', keeping SQLite's timezone and age modifiers active.
            entries.create_function("datetime", -1, frozen_datetime)
            entries.executemany(
                "INSERT INTO ignorelist (ignorelist_id, last_seen) VALUES (?, ?)",
                [
                    ("old", "2026-11-01 09:59:59"),
                    ("boundary", "2026-11-01 10:00:00"),
                    ("recent", "2026-11-01 10:00:01"),
                    ("within_30_days", "2026-11-21 10:00:00"),
                    ("unknown", None),
                    ("invalid", "invalid"),
                ],
            )
            entries.commit()
            with patch(
                "src.database.ignorelist.connect_to_db", return_value=entries
            ), patch("src.database.ignorelist.disconnect_from_db"):
                self.assertEqual(delete_stale_ignorelist_entries(), 2)
            remaining = {
                row[0]
                for row in entries.execute("SELECT ignorelist_id FROM ignorelist")
            }
            self.assertEqual(
                remaining,
                {"boundary", "recent", "within_30_days", "invalid"},
            )

    def test_bulk_delete_purges_unseen_entries_without_waiting_30_days(self):
        with closing(sqlite3.connect(":memory:")) as entries:
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            entries.execute(
                "INSERT INTO ignorelist (ignorelist_id, ignorelist_added, first_seen) "
                "VALUES ('unseen', datetime('now', 'localtime'), datetime('now', 'localtime'))"
            )
            entries.commit()
            with patch(
                "src.database.ignorelist.connect_to_db", return_value=entries
            ), patch("src.database.ignorelist.disconnect_from_db"):
                self.assertEqual(delete_stale_ignorelist_entries(), 1)
            self.assertEqual(
                entries.execute("SELECT COUNT(*) FROM ignorelist").fetchone()[0],
                0,
            )

    def test_missing_flow_database_does_not_prevent_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            entries = sqlite3.connect(":memory:")
            self.addCleanup(entries.close)
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            entries.execute("INSERT INTO ignorelist (ignorelist_id) VALUES ('unseen')")
            entries.commit()
            missing_path = Path(directory) / "missing.db"
            with patch(
                "src.database.ignorelist.connect_to_db", return_value=entries
            ), patch("src.database.ignorelist.disconnect_from_db"), patch.dict(
                "src.database.core.TABLE_DB_MAP", {"allflows": str(missing_path)}
            ):
                self.assertEqual(delete_stale_ignorelist_entries(), 1)
            self.assertEqual(
                entries.execute("SELECT COUNT(*) FROM ignorelist").fetchone()[0], 0
            )
            self.assertFalse(missing_path.exists())
            entries.close()

    def test_route_returns_count_and_reports_failure(self):
        app = Bottle()
        setup_ignorelist_routes(app)
        for result, error, expected_status in [
            (4, None, "200"),
            (0, None, "200"),
            (None, RuntimeError("failed"), "500"),
        ]:
            with self.subTest(result=result, error=error):
                statuses = []
                with patch(
                    "src.routers.ignorelist.delete_stale_ignorelist_entries",
                    return_value=result,
                    side_effect=error,
                ) as cleanup:
                    body = b"".join(
                        app(
                            {
                                "REQUEST_METHOD": "DELETE",
                                "PATH_INFO": "/api/ignorelist/stale",
                                "SERVER_NAME": "localhost",
                                "SERVER_PORT": "80",
                                "SERVER_PROTOCOL": "HTTP/1.1",
                                "wsgi.url_scheme": "http",
                                "wsgi.input": BytesIO(),
                                "wsgi.errors": BytesIO(),
                            },
                            lambda status, headers, exc_info=None: statuses.append(
                                status
                            ),
                        )
                    )
                cleanup.assert_called_once_with()
                self.assertTrue(statuses[0].startswith(expected_status))
                payload = json.loads(body)
                if error:
                    self.assertIn("error", payload)
                else:
                    self.assertEqual(payload["deleted_count"], result)
