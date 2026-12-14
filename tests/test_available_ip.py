import ipaddress
import json
import sqlite3
import unittest
from io import BytesIO
from unittest.mock import patch
from urllib.parse import urlencode

from bottle import Bottle

from src.database.localhosts import get_available_ip_address
from src.routers.localhosts import setup_localhosts_routes


class AvailableIpTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.execute(
            "CREATE TABLE localhosts (ip_address TEXT, acknowledged INTEGER, last_seen TEXT)"
        )
        self.config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.0.2.0/24", "router": "192.0.2.1"},
                ]
            )
        }
        for target, kwargs in [
            ("src.database.localhosts.connect_to_db", {"return_value": self.conn}),
            ("src.database.localhosts.disconnect_from_db", {}),
            (
                "src.database.localhosts.get_config_settings",
                {"return_value": self.config},
            ),
            ("src.routers.localhosts.log_error", {}),
            ("src.routers.localhosts.log_warn", {}),
        ]:
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.app = Bottle()
        setup_localhosts_routes(self.app)

    def lookup(self, network):
        return get_available_ip_address(ipaddress.IPv4Network(network))

    def request(self, network=None):
        statuses = []
        headers = []
        body = b"".join(
            self.app(
                {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": "/api/localhosts/available-ip",
                    "QUERY_STRING": (
                        urlencode({"network": network}) if network is not None else ""
                    ),
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(),
                    "wsgi.errors": BytesIO(),
                },
                lambda status, values, exc_info=None: (
                    statuses.append(status),
                    headers.extend(values),
                ),
            )
        )
        return int(statuses[0].split()[0]), dict(headers), json.loads(body)

    def test_skips_all_inventory_records_and_router_without_writes(self):
        self.conn.executemany(
            "INSERT INTO localhosts VALUES (?, ?, ?)",
            [
                ("192.0.2.2", 0, None),
                ("192.0.2.3", 1, "2000-01-01 00:00:00"),
                ("198.51.100.4", 1, None),
                ("aa:bb:cc:dd:ee:ff", 0, None),
                ("2001:db8::1", 1, None),
                (None, 0, None),
            ],
        )
        before = self.conn.execute("SELECT * FROM localhosts").fetchall()
        changes = self.conn.total_changes
        self.assertEqual(self.lookup("192.0.2.0/24"), "192.0.2.4")
        self.assertEqual(self.lookup("192.0.2.0/24"), "192.0.2.4")
        self.assertEqual(self.conn.total_changes, changes)
        self.assertEqual(
            self.conn.execute("SELECT * FROM localhosts").fetchall(), before
        )

    def test_subnet_boundaries_and_small_networks(self):
        for network, expected in [
            ("198.51.100.0/30", "198.51.100.1"),
            ("198.51.100.0/31", "198.51.100.0"),
            ("198.51.100.7/32", "198.51.100.7"),
            ("0.0.0.0/0", "0.0.0.1"),
        ]:
            with self.subTest(network=network):
                self.assertEqual(self.lookup(network), expected)

    def test_empty_configuration_and_inventory(self):
        self.config.clear()
        self.assertEqual(self.lookup("192.0.2.0/24"), "192.0.2.1")

    def test_exhaustion_excludes_network_and_broadcast(self):
        self.conn.execute("INSERT INTO localhosts VALUES ('192.0.2.2', 0, NULL)")
        self.assertIsNone(self.lookup("192.0.2.0/30"))
        status, _, payload = self.request("192.0.2.0/30")
        self.assertEqual(status, 404)
        self.assertIn("error", payload)
        self.assertNotIn("ip_address", payload)

    def test_route_returns_only_address_and_normalizes_network(self):
        for network in ["192.0.2.0/24", "192.0.2.42/24"]:
            with self.subTest(network=network):
                status, headers, payload = self.request(network)
                self.assertEqual(status, 200)
                self.assertEqual(payload, {"ip_address": "192.0.2.2"})
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertIn("application/json", headers["Content-Type"])

    def test_route_rejects_missing_invalid_and_ipv6_networks(self):
        with patch("src.routers.localhosts.get_available_ip_address") as lookup:
            for network in [
                None,
                "",
                "invalid",
                "192.0.2.1",
                "192.0.2.0/33",
                "2001:db8::/64",
                "192.0.2.0/24;DROP TABLE localhosts",
            ]:
                with self.subTest(network=network):
                    status, _, payload = self.request(network)
                    self.assertEqual(status, 400)
                    self.assertIn("error", payload)
            lookup.assert_not_called()

    def test_database_failures_never_return_a_suggestion(self):
        with patch("src.database.localhosts.connect_to_db", return_value=None):
            with self.assertRaises(sqlite3.OperationalError):
                self.lookup("192.0.2.0/24")
            self.assertEqual(self.request("192.0.2.0/24")[0], 500)

        self.conn.execute("DROP TABLE localhosts")
        with patch("src.database.localhosts.disconnect_from_db") as disconnect:
            with self.assertRaises(sqlite3.Error):
                self.lookup("192.0.2.0/24")
            disconnect.assert_called_once_with(self.conn)
        status, _, payload = self.request("192.0.2.0/24")
        self.assertEqual(status, 500)
        self.assertNotIn("ip_address", payload)

    def test_configuration_failures_never_return_a_suggestion(self):
        with patch("src.database.localhosts.get_config_settings", return_value=None):
            self.assertEqual(self.request("192.0.2.0/24")[0], 500)
        for raw in ["invalid", "null", "{}", "[1]", '[{"router": []}]']:
            with self.subTest(raw=raw):
                self.config["LocalNetworks"] = raw
                status, _, payload = self.request("192.0.2.0/24")
                self.assertEqual(status, 500)
                self.assertNotIn("ip_address", payload)


if __name__ == "__main__":
    unittest.main()
