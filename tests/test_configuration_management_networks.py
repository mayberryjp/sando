import json
import sqlite3
import unittest
from io import BytesIO
from unittest.mock import patch

from bottle import Bottle

from src.const import CONST_CREATE_CONFIG_SQL
from src.database.common import init_configurations_from_variable
from src.routers.configurations import setup_configurations_routes


class ManagementNetworkConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(CONST_CREATE_CONFIG_SQL)
        for target, kwargs in (
            ("src.database.configuration.connect_to_db", {"return_value": self.conn}),
            ("src.database.configuration.disconnect_from_db", {}),
            ("src.database.configuration.log_info", {}),
            ("src.routers.configurations.log_info", {}),
            ("src.routers.configurations.log_error", {}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = Bottle()
        setup_configurations_routes(self.app)
        self.conn.execute(
            "INSERT INTO configuration (key, value) VALUES (?, ?)",
            ("ManagementNetworks", "[]"),
        )
        self.conn.commit()

    def request_configuration(self, method, value=None):
        payload = (
            json.dumps({"key": "ManagementNetworks", "value": value}).encode()
            if method == "POST"
            else b""
        )
        statuses = []
        body = b"".join(
            self.app(
                {
                    "REQUEST_METHOD": method,
                    "PATH_INFO": "/api/configurations",
                    "QUERY_STRING": "",
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "CONTENT_TYPE": "application/json",
                    "CONTENT_LENGTH": str(len(payload)),
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(payload),
                    "wsgi.errors": BytesIO(),
                },
                lambda status, headers, exc_info=None: statuses.append(status),
            )
        )
        return int(statuses[0].split()[0]), json.loads(body)

    def test_api_persists_normalized_networks_and_can_clear_them(self):
        networks = ["10.3.20.13/32", "10.4.20.13/24", "2001:db8::13/128"]
        for value in (json.dumps(networks), networks, "[]"):
            with self.subTest(value=value):
                status, body = self.request_configuration("POST", value)
                self.assertEqual(status, 200)
                self.assertIn("message", body)
                status, settings = self.request_configuration("GET")
                self.assertEqual(status, 200)
                stored = next(
                    entry["value"]
                    for entry in settings
                    if entry["key"] == "ManagementNetworks"
                )
                self.assertEqual(
                    json.loads(stored),
                    (
                        []
                        if value == "[]"
                        else ["10.3.20.13/32", "10.4.20.0/24", "2001:db8::13/128"]
                    ),
                )

    def test_api_rejects_invalid_networks_without_changing_configuration(self):
        for value in (
            "not-json",
            "{}",
            '"10.3.20.13/32"',
            '["10.3.20.13/33"]',
            '["10.3.20.13/32", "not-a-network"]',
            '[{"cidr": "10.3.20.13/32"}]',
            "[123]",
            "[null]",
        ):
            with self.subTest(value=value):
                status, body = self.request_configuration("POST", value)
                self.assertEqual(status, 400)
                self.assertIn("ManagementNetworks", body["error"])
                self.assertEqual(
                    self.conn.execute(
                        "SELECT value FROM configuration WHERE key = ?",
                        ("ManagementNetworks",),
                    ).fetchone()[0],
                    "[]",
                )

    def test_api_reports_persistence_failure(self):
        with patch(
            "src.routers.configurations.update_config_setting", return_value=False
        ):
            status, body = self.request_configuration("POST", '["10.3.20.13/32"]')
        self.assertEqual(status, 500)
        self.assertIn("error", body)

    def test_startup_adds_default_without_overwriting_existing_networks(self):
        self.conn.execute("DELETE FROM configuration")
        self.conn.commit()
        with (
            patch("src.database.common.connect_to_db", return_value=self.conn),
            patch("src.database.common.disconnect_from_db"),
            patch("src.database.common.log_info"),
        ):
            self.assertEqual(
                init_configurations_from_variable()["ManagementNetworks"], "[]"
            )
            self.conn.execute(
                "UPDATE configuration SET value = ? WHERE key = ?",
                ('["10.3.20.13/32"]', "ManagementNetworks"),
            )
            self.conn.commit()
            self.assertEqual(
                init_configurations_from_variable()["ManagementNetworks"],
                '["10.3.20.13/32"]',
            )
