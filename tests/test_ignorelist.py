import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack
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
        self.conn.executescript(CONST_CREATE_ALLFLOWS_SQL + CONST_CREATE_ALERTS_SQL)
        database_patch = patch.dict(
            "src.database.core.TABLE_DB_MAP",
            {name: str(database) for name in ("allflows", "alerts")},
        )
        database_patch.start()
        self.addCleanup(database_patch.stop)
        for module in (
            "src.database.allflows",
            "src.database.alerts",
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
        flows_path = self.database.with_name("flows.db")
        flows = sqlite3.connect(flows_path)
        try:
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
        finally:
            flows.close()
        self.insert_entry()
        etag = self.request()[1]["ETag"]
        with patch.dict(
            "src.database.ignorelist.TABLE_DB_MAP", {"allflows": str(flows_path)}
        ):
            self.assertEqual(delete_stale_ignorelist_entries(), 1)
        status, headers, body = self.request(etag=etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        self.assertEqual(json.loads(body), [])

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
            "src.routers.ignorelist.log_error",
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

    def test_repeated_tag_groups_preserve_date_counts_and_latest_activity(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
            entries_path = Path(directory) / "ignorelist.db"
            flows_path = Path(directory) / "flows.db"
            entries = sqlite3.connect(entries_path)
            flows = sqlite3.connect(flows_path)
            cleanup.callback(entries.close)
            cleanup.callback(flows.close)
            entries.executescript(CONST_CREATE_IGNORELIST_SQL)
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
            identifiers = ("old", "recent", "mixed", "invalid", "unknown", "unseen")
            entries.executemany(
                "INSERT INTO ignorelist (ignorelist_id) VALUES (?)",
                [(name,) for name in identifiers],
            )
            for name in ("old", "recent", "mixed", "invalid"):
                flows.executemany(
                    "INSERT INTO allflows VALUES (?, ?)",
                    [(f"Other; IgnoreList_{name} ;Extra", "2000-01-01 00:00:00")]
                    * 5,
                )
            flows.executemany(
                "INSERT INTO allflows VALUES (?, ?)",
                [
                    ("Other; IgnoreList_old ;Extra", "2001-01-01 00:00:00"),
                    ("IgnoreList_old;IgnoreList_old;Other", "2002-01-01 00:00:00"),
                    ("Other; IgnoreList_recent ;Extra", "2099-01-01 00:00:00"),
                    ("IgnoreList_recent;Other", "2000-01-01 00:00:00"),
                    ("Other; IgnoreList_mixed ;Extra", None),
                    ("Other; IgnoreList_invalid ;Extra", "invalid"),
                    ("Other;IgnoreList_unknown;Extra", None),
                    ("Other;IgnoreList_unknown;Extra", None),
                    ("Other;IgnoreList_unknown", None),
                    ("IgnoreList_unseen_long", "2099-01-01 00:00:00"),
                    ("Other;Extra", "invalid"),
                ],
            )
            entries.commit()
            flows.commit()
            with patch.dict(
                "src.database.ignorelist.TABLE_DB_MAP",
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
                        ("unseen", None, "no_flow_history"),
                    ],
                )
                self.assertEqual(delete_stale_ignorelist_entries(), 3)
                self.assertEqual(
                    {
                        row[0]
                        for row in entries.execute("SELECT ignorelist_id FROM ignorelist")
                    },
                    {"recent", "mixed", "invalid"},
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
                "mixed",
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
            for tag, modifier in (
                (" IgnoreList_old ;IgnoreList_prefix;Other;", "-40 days"),
                ("IgnoreList_old", "-31 days"),
                ("IgnoreList_recent", "-40 days"),
                ("IgnoreList_recent", "-1 day"),
                ("IgnoreList_prefix_long", "-1 day"),
                ("IgnoreList_mixed", "-31 days"),
            ):
                flows.execute(
                    "INSERT INTO allflows VALUES (?, datetime('now', 'localtime', ?))",
                    (tag, modifier),
                )
            flows.executemany(
                "INSERT INTO allflows VALUES (?, ?)",
                [
                    ("IgnoreList_unknown", None),
                    ("IgnoreList_mixed", None),
                    ("IgnoreList_invalid", "invalid"),
                    ("IgnoreList_unseen_long", "2026-11-30 08:00:00"),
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
                "src.database.ignorelist.TABLE_DB_MAP",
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
                        "last_seen": flows.execute(
                            "SELECT last_seen FROM allflows WHERE tags = 'IgnoreList_old'"
                        ).fetchone()[0],
                        "reason": "inactive",
                    },
                )
                self.assertEqual(by_id["unknown"]["reason"], "unknown_last_seen")
                self.assertEqual(by_id["unseen"]["reason"], "no_flow_history")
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
            missing_path = Path(directory) / "missing.db"
            with sqlite3.connect(entries_path) as conn:
                conn.executescript(CONST_CREATE_IGNORELIST_SQL)
            conn.close()
            with patch.dict(
                "src.database.ignorelist.TABLE_DB_MAP",
                {
                    "ignorelist": str(entries_path),
                    "allflows": str(missing_path),
                },
            ):
                status, body = self.request_preview()
            self.assertEqual(status, 500)
            self.assertIn("error", body)
            self.assertFalse(missing_path.exists())

    def test_bulk_delete_uses_latest_exact_tag_and_deletes_null_last_seen(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
            flows_path = Path(directory) / "flows.db"
            flows = sqlite3.connect(flows_path)
            cleanup.callback(flows.close)
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
            entries = sqlite3.connect(":memory:")
            cleanup.callback(entries.close)
            entries.execute("CREATE TABLE ignorelist (ignorelist_id TEXT PRIMARY KEY)")
            identifiers = [
                "old",
                "other_host",
                "recent",
                "boundary",
                "unseen",
                "unknown",
                "invalid",
                "prefix",
                "prefix_long",
                "mixed_unknown",
                "recent_unknown",
            ]
            entries.executemany(
                "INSERT INTO ignorelist VALUES (?)", [(name,) for name in identifiers]
            )
            for tag, modifier in [
                (" IgnoreList_old ;IgnoreList_other_host;unrelated", "-31 days"),
                ("IgnoreList_recent", "-40 days"),
                ("IgnoreList_recent", "-1 day"),
                ("IgnoreList_boundary", "-30 days"),
                ("IgnoreList_prefix", "-31 days"),
                ("IgnoreList_prefix_long", "-1 day"),
                ("IgnoreList_unseen_long", "-1 day"),
                ("IgnoreList_mixed_unknown", "-31 days"),
                ("IgnoreList_recent_unknown", "-1 day"),
            ]:
                flows.execute(
                    "INSERT INTO allflows VALUES (?, datetime('now', 'localtime', ?))",
                    (tag, modifier),
                )
            flows.executemany(
                "INSERT INTO allflows VALUES (?, ?)",
                [
                    ("IgnoreList_unknown", None),
                    ("IgnoreList_unknown", None),
                    ("IgnoreList_invalid", "invalid"),
                    ("IgnoreList_mixed_unknown", None),
                    ("IgnoreList_recent_unknown", None),
                    (None, None),
                    ("", None),
                ],
            )
            flows.commit()
            flows.close()
            entries.commit()
            with patch(
                "src.database.ignorelist.connect_to_db", return_value=entries
            ), patch("src.database.ignorelist.disconnect_from_db"), patch.dict(
                "src.database.ignorelist.TABLE_DB_MAP", {"allflows": str(flows_path)}
            ):
                self.assertEqual(delete_stale_ignorelist_entries(), 5)
            remaining = {
                row[0]
                for row in entries.execute("SELECT ignorelist_id FROM ignorelist")
            }
            self.assertEqual(
                remaining,
                set(identifiers) - {"old", "other_host", "prefix", "unseen", "unknown"},
            )
            entries.close()

    def test_bulk_delete_purges_unseen_entries_without_waiting_30_days(self):
        with tempfile.TemporaryDirectory() as directory:
            flows_path = Path(directory) / "flows.db"
            flows = sqlite3.connect(flows_path)
            flows.execute("CREATE TABLE allflows (tags TEXT, last_seen TEXT)")
            flows.close()
            entries = sqlite3.connect(":memory:")
            try:
                entries.execute(
                    "CREATE TABLE ignorelist (ignorelist_id TEXT PRIMARY KEY)"
                )
                entries.execute("INSERT INTO ignorelist VALUES ('unseen')")
                entries.commit()
                with patch(
                    "src.database.ignorelist.connect_to_db", return_value=entries
                ), patch("src.database.ignorelist.disconnect_from_db"), patch.dict(
                    "src.database.ignorelist.TABLE_DB_MAP",
                    {"allflows": str(flows_path)},
                ):
                    self.assertEqual(delete_stale_ignorelist_entries(), 1)
                self.assertEqual(
                    entries.execute("SELECT COUNT(*) FROM ignorelist").fetchone()[0],
                    0,
                )
            finally:
                entries.close()

    def test_missing_flow_database_does_not_delete_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            entries = sqlite3.connect(":memory:")
            self.addCleanup(entries.close)
            entries.execute("CREATE TABLE ignorelist (ignorelist_id TEXT)")
            entries.execute("INSERT INTO ignorelist VALUES ('keep')")
            entries.commit()
            missing_path = Path(directory) / "missing.db"
            with patch(
                "src.database.ignorelist.connect_to_db", return_value=entries
            ), patch("src.database.ignorelist.disconnect_from_db"), patch.dict(
                "src.database.ignorelist.TABLE_DB_MAP", {"allflows": str(missing_path)}
            ):
                with self.assertRaises(sqlite3.Error):
                    delete_stale_ignorelist_entries()
            self.assertEqual(
                entries.execute("SELECT COUNT(*) FROM ignorelist").fetchone()[0], 1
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
