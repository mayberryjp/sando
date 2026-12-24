import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch

from bottle import Bottle, HeaderDict

from src.const import CONST_CREATE_LOCALHOSTS_SQL
from src.database import common, localhosts
from src.routers.devices import setup_devices_routes
from src.routers.localhosts import setup_localhosts_routes


class LocalhostsTestCase(unittest.TestCase):
    def setUp(self):
        for module in (
            "src.database.localhosts",
            "src.database.common",
            "src.routers.localhosts",
            "src.routers.integrations",
        ):
            for name in ("log_info", "log_warn", "log_error"):
                patcher = patch(f"{module}.{name}")
                patcher.start()
                self.addCleanup(patcher.stop)


class LocalhostsDatabaseTests(LocalhostsTestCase):
    def test_homepage_includes_maximum_current_host_threat_score(self):
        import json

        from bottle import Bottle

        from src.routers.integrations import setup_integrations_routes

        app = Bottle()
        setup_integrations_routes(app)
        homepage = next(route for route in app.routes if route.rule == "/api/homepage")

        for scores, expected in [
            ([12, 90, 35, None], 90),
            ([0, 0], 0),
            ([None], 0),
            ([], 0),
        ]:
            with self.subTest(scores=scores):

                def connect(table_name):
                    conn = sqlite3.connect(":memory:")
                    if table_name in ("alerts", "actions"):
                        conn.execute(
                            f"CREATE TABLE {table_name} (acknowledged INTEGER)"
                        )
                        return conn
                    conn.execute(
                        "CREATE TABLE localhosts (acknowledged INTEGER, threat_score INTEGER)"
                    )
                    conn.executemany(
                        "INSERT INTO localhosts VALUES (0, ?)",
                        [(score,) for score in scores],
                    )
                    return conn

                with patch(
                    "src.database.common.connect_to_db", side_effect=connect
                ), patch(
                    "src.database.common.get_average_threat_score", return_value=17
                ), patch(
                    "src.database.common.get_row_count", return_value=0
                ), patch(
                    "src.database.configuration.get_config_settings", return_value={}
                ):
                    result = json.loads(homepage.callback())

                self.assertEqual(result["maximum_threat_score"], expected)
                self.assertEqual(result["average_threat_score"], 17)

    def test_get_localhosts_all_includes_last_seen_column(self):
        class FakeCursor:
            description = [
                ("ip_address",),
                ("last_seen",),
                ("alert_if_offline",),
            ]

            def execute(self, query):
                self.query = query

            def fetchall(self):
                return [("192.0.2.10", "2026-05-31 07:49:00", 1)]

        class FakeConnection:
            def __init__(self):
                self.cursor_instance = FakeCursor()

            def cursor(self):
                return self.cursor_instance

        conn = FakeConnection()

        with patch("src.database.localhosts.connect_to_db", return_value=conn), patch(
            "src.database.localhosts.disconnect_from_db"
        ), patch("src.database.localhosts.get_config_settings", return_value={}):
            result = localhosts.get_localhosts_all()

        self.assertIn("last_seen", conn.cursor_instance.query)
        self.assertIn("alert_if_offline", conn.cursor_instance.query)
        self.assertEqual(
            result,
            [
                {
                    "ip_address": "192.0.2.10",
                    "last_seen": "2026-05-31 07:49:00",
                    "alert_if_offline": 1,
                    "connected_interface_name": None,
                    "connected_network": None,
                }
            ],
        )

    def test_update_localhost_alert_if_offline_by_ip(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            """
            CREATE TABLE localhosts (
                ip_address TEXT PRIMARY KEY,
                mac_address TEXT,
                alert_if_offline INTEGER DEFAULT 1
            )
            """
        )
        conn.execute(
            "INSERT INTO localhosts (ip_address, mac_address) VALUES (?, ?)",
            ("192.0.2.20", "AA:BB:CC:DD:EE:FF"),
        )
        conn.commit()

        with patch("src.database.localhosts.connect_to_db", return_value=conn), patch(
            "src.database.localhosts.disconnect_from_db"
        ):
            result = localhosts.update_localhost_alert_if_offline("192.0.2.20", False)

        self.assertTrue(result)
        alert_if_offline = conn.execute(
            "SELECT alert_if_offline FROM localhosts WHERE ip_address = ?",
            ("192.0.2.20",),
        ).fetchone()[0]
        self.assertEqual(alert_if_offline, 0)
        conn.close()

    def test_schema21_migration_adds_alert_if_offline_default_enabled(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            """
            CREATE TABLE localhosts (
                ip_address TEXT PRIMARY KEY,
                mac_address TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO localhosts (ip_address, mac_address) VALUES (?, ?)",
            ("192.0.2.30", "AA:BB:CC:DD:EE:00"),
        )
        conn.commit()

        with patch("src.database.common.connect_to_db", return_value=conn), patch(
            "src.database.common.disconnect_from_db"
        ):
            result = common.migrate_configurations_schema20_to_schema21()

        self.assertTrue(result)
        columns = [row[1] for row in conn.execute("PRAGMA table_info(localhosts)")]
        self.assertIn("alert_if_offline", columns)
        alert_if_offline = conn.execute(
            "SELECT alert_if_offline FROM localhosts WHERE ip_address = ?",
            ("192.0.2.30",),
        ).fetchone()[0]
        self.assertEqual(alert_if_offline, 1)
        conn.close()


class LocalhostDomainNameTests(LocalhostsTestCase):
    def test_update_localhost_domain_name_by_ip(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            """
            CREATE TABLE localhosts (
                ip_address TEXT PRIMARY KEY,
                mac_address TEXT,
                domain_name TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO localhosts (ip_address, mac_address) VALUES (?, ?)",
            ("192.0.2.40", "AA:BB:CC:DD:EE:11"),
        )
        conn.commit()

        with patch("src.database.localhosts.connect_to_db", return_value=conn), patch(
            "src.database.localhosts.disconnect_from_db"
        ):
            result = localhosts.update_localhost_domain_name(
                "192.0.2.40", "server.example.com"
            )

        self.assertTrue(result)
        domain_name = conn.execute(
            "SELECT domain_name FROM localhosts WHERE ip_address = ?",
            ("192.0.2.40",),
        ).fetchone()[0]
        self.assertEqual(domain_name, "server.example.com")
        conn.close()

    def test_update_localhost_domain_name_missing_host(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            """
            CREATE TABLE localhosts (
                ip_address TEXT PRIMARY KEY,
                mac_address TEXT,
                domain_name TEXT
            )
            """
        )
        conn.commit()

        with patch("src.database.localhosts.connect_to_db", return_value=conn), patch(
            "src.database.localhosts.disconnect_from_db"
        ):
            result = localhosts.update_localhost_domain_name(
                "198.51.100.5", "nope.example.com"
            )

        self.assertFalse(result)
        conn.close()

    def test_schema22_migration_adds_domain_name(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(
            """
            CREATE TABLE localhosts (
                ip_address TEXT PRIMARY KEY,
                mac_address TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO localhosts (ip_address, mac_address) VALUES (?, ?)",
            ("192.0.2.50", "AA:BB:CC:DD:EE:22"),
        )
        conn.commit()

        with patch("src.database.common.connect_to_db", return_value=conn), patch(
            "src.database.common.disconnect_from_db"
        ):
            result = common.migrate_configurations_schema21_to_schema22()

        self.assertTrue(result)
        columns = [row[1] for row in conn.execute("PRAGMA table_info(localhosts)")]
        self.assertIn("domain_name", columns)
        conn.close()


class DockerHostTests(LocalhostsTestCase):
    def setUp(self):
        super().setUp()
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(CONST_CREATE_LOCALHOSTS_SQL)
        self.conn.executemany(
            """
            INSERT INTO localhosts (ip_address, icon, local_description, mac_address)
            VALUES (?, ?, ?, ?)
            """,
            [
                ("192.0.2.10", "LINUX_SERVER", "Linux server", "AA:BB:CC:DD:EE:10"),
                ("192.0.2.20", "WINDOWS_SERVER", "Windows server", None),
                ("192.0.2.30", "DESKTOP", "Desktop", None),
                ("192.0.2.40", None, "Container", None),
            ],
        )
        self.conn.commit()
        config_patch = patch(
            "src.database.localhosts.get_config_settings", return_value={}
        )
        self.config = config_patch.start()
        self.addCleanup(config_patch.stop)
        for target in ("src.database.localhosts", "src.database.common"):
            for name, kwargs in [
                ("connect_to_db", {"return_value": self.conn}),
                ("disconnect_from_db", {}),
            ]:
                patcher = patch(f"{target}.{name}", **kwargs)
                patcher.start()
                self.addCleanup(patcher.stop)
        self.app = Bottle()
        setup_localhosts_routes(self.app)

    def request(self, method, path, payload=None):
        statuses = []
        raw = json.dumps(payload).encode() if payload is not None else b""
        body = b"".join(
            self.app(
                {
                    "REQUEST_METHOD": method,
                    "PATH_INFO": path,
                    "QUERY_STRING": "",
                    "CONTENT_TYPE": "application/json",
                    "CONTENT_LENGTH": str(len(raw)),
                    "SERVER_NAME": "localhost",
                    "SERVER_PORT": "80",
                    "SERVER_PROTOCOL": "HTTP/1.1",
                    "wsgi.url_scheme": "http",
                    "wsgi.input": BytesIO(raw),
                    "wsgi.errors": StringIO(),
                },
                lambda status, headers, exc_info=None: statuses.append(status),
            )
        )
        return int(statuses[0].split()[0]), json.loads(body)

    def update(self, payload, ip="192.0.2.40"):
        return self.request("PUT", f"/api/localhosts/{ip}", payload)

    def request_host_list(self, etag=None, app=None, method="GET"):
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": "/api/localhosts",
            "QUERY_STRING": "",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "wsgi.url_scheme": "http",
            "wsgi.input": BytesIO(),
            "wsgi.errors": StringIO(),
        }
        if etag is not None:
            environ["HTTP_IF_NONE_MATCH"] = etag
        result = []
        body = b"".join(
            (app or self.app)(
                environ,
                lambda status, headers, exc_info=None: result.append(
                    (int(status.split()[0]), HeaderDict(headers))
                ),
            )
        )
        return result[0][0], result[0][1], body

    def test_conditional_host_list_tracks_host_and_network_changes(self):
        status, headers, body = self.request_host_list()
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)), 4)
        etag = headers["ETag"]
        for validator in (etag, "W/" + etag, f'"old", W/{etag}', "*"):
            with self.subTest(validator=validator):
                status, headers, body = self.request_host_list(validator)
                self.assertEqual((status, headers["ETag"], body), (304, etag, b""))

        self.conn.execute(
            "UPDATE localhosts SET total_bytes_src = 42 WHERE ip_address = ?",
            ("192.0.2.10",),
        )
        self.conn.commit()
        status, headers, body = self.request_host_list(etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        hosts = {host["ip_address"]: host for host in json.loads(body)}
        self.assertEqual(hosts["192.0.2.10"]["total_bytes_src"], 42)

        etag = headers["ETag"]
        self.config.return_value = {
            "LocalNetworks": json.dumps(
                [{"cidr": "192.0.2.0/24", "firewall_interface_name": "LAN"}]
            )
        }
        status, headers, body = self.request_host_list(etag)
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], etag)
        hosts = {host["ip_address"]: host for host in json.loads(body)}
        self.assertEqual(hosts["192.0.2.10"]["connected_interface_name"], "lan")

    def test_empty_host_list_and_database_failure(self):
        etag = self.request_host_list()[1]["ETag"]
        self.conn.execute("DELETE FROM localhosts")
        self.conn.commit()
        status, headers, body = self.request_host_list(etag)
        self.assertEqual((status, json.loads(body)), (200, []))
        self.assertNotEqual(headers["ETag"], etag)
        etag = headers["ETag"]
        self.assertEqual(self.request_host_list(etag)[0::2], (304, b""))
        with patch(
            "src.routers.localhosts.get_localhosts_all",
            side_effect=sqlite3.OperationalError("database unavailable"),
        ):
            status, headers, body = self.request_host_list("*")
        self.assertEqual(status, 500)
        self.assertNotIn("ETag", headers)
        self.assertIn("error", json.loads(body))

    def test_api_cors_allows_conditional_requests(self):
        from src.processes.api import app

        status, headers, _ = self.request_host_list(app=app, method="OPTIONS")
        self.assertEqual(status, 200)
        self.assertIn("If-None-Match", headers["Access-Control-Allow-Headers"])
        status, headers, _ = self.request_host_list(app=app)
        self.assertEqual(status, 200)
        self.assertIn("ETag", headers["Access-Control-Expose-Headers"])
        etag = headers["ETag"]
        status, headers, body = self.request_host_list(etag, app=app)
        self.assertEqual((status, body), (304, b""))
        self.assertIn("ETag", headers["Access-Control-Expose-Headers"])

    def test_assign_ip_to_dhcp_only_host_updates_only_matching_device(self):
        mac = "02:00:0A:00:14:1C"
        other_mac = "02:00:0A:00:14:1D"
        self.assertTrue(localhosts.insert_localhost_basic_by_mac(other_mac))
        for identifier in (mac, "10.0.20.28"):
            with self.subTest(identifier=identifier):
                self.conn.execute(
                    "DELETE FROM localhosts WHERE mac_address = ?", (mac,)
                )
                self.conn.commit()
                self.assertTrue(localhosts.insert_localhost_basic_by_mac(mac))
                before = self.conn.execute(
                    "SELECT first_seen FROM localhosts WHERE mac_address = ?", (mac,)
                ).fetchone()
                status, body = self.update(
                    {
                        "ip_address": "10.0.20.28",
                        "mac_address": mac,
                        "local_description": "DHCP device",
                        "icon": "DESKTOP",
                        "ip6_address": "2001:db8::28",
                        "domain_name": "device.example.com",
                        "alert_if_offline": False,
                    },
                    ip=identifier,
                )
                self.assertEqual(status, 200, body)
                status, host = self.request("GET", f"/api/localhosts/{mac}")
                self.assertEqual(status, 200)
                self.assertEqual(host["ip_address"], "10.0.20.28")
                self.assertEqual(host["local_description"], "DHCP device")
                self.assertEqual(host["icon"], "DESKTOP")
                self.assertEqual(host["acknowledged"], 1)
                self.assertEqual(host["first_seen"], before[0])
                self.assertEqual(host["ip6_address"], "2001:db8::28")
                self.assertEqual(host["domain_name"], "device.example.com")
                self.assertEqual(host["alert_if_offline"], 0)
                self.assertEqual(
                    self.conn.execute(
                        "SELECT ip_address, acknowledged FROM localhosts "
                        "WHERE mac_address = ?",
                        (other_mac,),
                    ).fetchone(),
                    (None, 0),
                )

    def test_connected_network_metadata_is_consistent_across_host_readers(self):
        scopes = [
            {"cidr": "10.0.0.0/8", "firewall_interface_name": "BROAD"},
            {"cidr": "10.1.10.2/24", "firewall_interface_name": "SERVER_VLAN"},
            {"cidr": "10.1.10.0/24", "firewall_interface_name": "LATER"},
            {"cidr": "2001:db8::2/64", "firewall_interface_name": "IPV6_VLAN"},
            {"cidr": "198.51.100.0/24"},
        ]
        self.config.return_value = {"LocalNetworks": json.dumps(scopes)}
        cases = [
            ("10.1.10.2", "server_vlan", "10.1.10.2/24"),
            ("2001:db8::10", "ipv6_vlan", "2001:db8::2/64"),
            ("198.51.100.10", None, "198.51.100.0/24"),
            ("203.0.113.10", None, None),
        ]
        for address, interface, network in cases:
            self.conn.execute(
                "INSERT INTO localhosts (ip_address) VALUES (?)", (address,)
            )
            with self.subTest(address=address):
                status, detail = self.request("GET", f"/api/localhosts/{address}")
                self.assertEqual(status, 200)
                for host in [
                    detail,
                    localhosts.get_localhost(address),
                    localhosts.get_localhost_as_dict(address),
                ]:
                    self.assertEqual(host["connected_interface_name"], interface)
                    self.assertEqual(host["connected_network"], network)

        self.config.reset_mock()
        status, hosts = self.request("GET", "/api/localhosts")
        self.assertEqual(status, 200)
        self.config.assert_called_once_with()
        by_ip = {host["ip_address"]: host for host in hosts}
        for address, interface, network in cases:
            self.assertEqual(by_ip[address]["connected_interface_name"], interface)
            self.assertEqual(by_ip[address]["connected_network"], network)

        self.config.return_value = {
            "LocalNetworks": json.dumps(
                [{"cidr": "10.1.10.0/24", "firewall_interface_name": "RENAMED"}]
            )
        }
        self.assertEqual(
            self.request("GET", "/api/localhosts/10.1.10.2")[1][
                "connected_interface_name"
            ],
            "renamed",
        )

    def test_network_configuration_failures_are_not_reported_as_unmatched(self):
        for config in [
            None,
            {"LocalNetworks": "not-json"},
            {"LocalNetworks": "{}"},
            {"LocalNetworks": '[{"router": "192.0.2.1"}]'},
            {"LocalNetworks": '[{"cidr": "invalid"}]'},
            {
                "LocalNetworks": '[{"cidr": "192.0.2.0/24", "firewall_interface_name": 1}]'
            },
        ]:
            with self.subTest(config=config), patch(
                "src.database.configuration.log_error"
            ):
                self.config.return_value = config
                for path in ["/api/localhosts", "/api/localhosts/192.0.2.40"]:
                    status, body = self.request("GET", path)
                    self.assertEqual(status, 500)
                    self.assertIn("error", body)
                for reader, args in [
                    (localhosts.get_localhosts_all, ()),
                    (localhosts.get_localhost, ("192.0.2.40",)),
                    (localhosts.get_localhost_as_dict, ("192.0.2.40",)),
                ]:
                    with self.assertRaises((sqlite3.OperationalError, ValueError)):
                        reader(*args)

    def test_dropdown_only_returns_linux_and_windows_servers(self):
        status, hosts = self.request("GET", "/api/localhosts/docker-hosts")
        self.assertEqual(status, 200)
        self.assertEqual(
            hosts,
            [
                {
                    "ip_address": "192.0.2.10",
                    "local_description": "Linux server",
                    "icon": "LINUX_SERVER",
                },
                {
                    "ip_address": "192.0.2.20",
                    "local_description": "Windows server",
                    "icon": "WINDOWS_SERVER",
                },
            ],
        )
        self.conn.execute("UPDATE localhosts SET icon = NULL")
        self.assertEqual(self.request("GET", "/api/localhosts/docker-hosts"), (200, []))

    def test_container_reference_round_trips_through_host_readers(self):
        for icon, server in [
            ("DOCKER_CONTAINER", "192.0.2.10"),
            ("DOCKER CONTAINER", "192.0.2.20"),
        ]:
            with self.subTest(icon=icon):
                self.assertEqual(
                    self.update(
                        {
                            "icon": icon,
                            "docker_host": server,
                        }
                    )[0],
                    200,
                )
                status, host = self.request("GET", "/api/localhosts/192.0.2.40")
                self.assertEqual(status, 200)
                self.assertEqual(host["icon"], "DOCKER_CONTAINER")
                self.assertEqual(host["docker_host"], server)
                status, hosts = self.request("GET", "/api/localhosts")
                self.assertEqual(status, 200)
                container = next(h for h in hosts if h["ip_address"] == "192.0.2.40")
                self.assertEqual(container["docker_host"], server)
                self.assertEqual(
                    localhosts.get_localhost("192.0.2.40")["docker_host"], server
                )
                self.assertEqual(
                    localhosts.get_localhost_as_dict("192.0.2.40")["docker_host"],
                    server,
                )

    def test_optional_reference_can_be_omitted_preserved_or_cleared(self):
        self.assertEqual(self.update({"icon": "DOCKER_CONTAINER"})[0], 200)
        self.assertIsNone(localhosts.get_localhost("192.0.2.40")["docker_host"])
        self.assertEqual(self.update({"docker_host": "192.0.2.10"})[0], 200)
        self.assertEqual(
            self.update({"local_description": "Renamed container"})[0], 200
        )
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["docker_host"], "192.0.2.10"
        )
        self.assertEqual(self.update({"docker_host": None})[0], 200)
        self.assertIsNone(localhosts.get_localhost("192.0.2.40")["docker_host"])
        self.assertEqual(self.update({"docker_host": "192.0.2.10"})[0], 200)
        self.assertEqual(self.update({"icon": "DESKTOP"})[0], 200)
        self.assertIsNone(localhosts.get_localhost("192.0.2.40")["docker_host"])

    def test_invalid_references_do_not_change_host(self):
        before = self.conn.execute("SELECT * FROM localhosts").fetchall()
        for icon, server in [
            ("DOCKER_CONTAINER", "192.0.2.99"),
            ("DOCKER_CONTAINER", "192.0.2.30"),
            ("DOCKER_CONTAINER", "192.0.2.40"),
            ("DOCKER_CONTAINER", "freeform.example.com"),
            ("DOCKER_CONTAINER", ""),
            ("DOCKER_CONTAINER", 123),
            ("DOCKER_CONTAINER", False),
            ("DOCKER_CONTAINER", []),
            ("DOCKER_CONTAINER", {}),
            ("DESKTOP", "192.0.2.10"),
        ]:
            with self.subTest(icon=icon, server=server):
                status, payload = self.update({"icon": icon, "docker_host": server})
                self.assertEqual(status, 400)
                self.assertIn("error", payload)
                self.assertEqual(
                    self.conn.execute("SELECT * FROM localhosts").fetchall(), before
                )

    def test_server_rename_and_reclassification_update_references(self):
        self.assertEqual(
            self.update(
                {
                    "icon": "DOCKER_CONTAINER",
                    "docker_host": "192.0.2.10",
                }
            )[0],
            200,
        )
        self.assertEqual(
            self.update(
                {"ip_address": "192.0.2.11", "icon": "LINUX_SERVER"}, ip="192.0.2.10"
            )[0],
            200,
        )
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["docker_host"], "192.0.2.11"
        )
        self.assertEqual(self.update({"icon": "DESKTOP"}, ip="192.0.2.11")[0], 200)
        self.assertIsNone(localhosts.get_localhost("192.0.2.40")["docker_host"])

    def test_server_deletion_clears_references_by_ip_or_mac(self):
        for function in (
            localhosts.delete_localhost,
            localhosts.delete_localhost_database,
        ):
            with self.subTest(function=function.__name__):
                self.conn.execute(
                    "INSERT OR IGNORE INTO localhosts (ip_address, icon, mac_address) "
                    "VALUES ('192.0.2.10', 'LINUX_SERVER', 'AA:BB:CC:DD:EE:10')"
                )
                self.assertEqual(
                    self.update(
                        {
                            "icon": "DOCKER_CONTAINER",
                            "docker_host": "192.0.2.10",
                        }
                    )[0],
                    200,
                )
                for sql in [
                    "CREATE TABLE IF NOT EXISTS alerts (ip_address TEXT)",
                    "CREATE TABLE IF NOT EXISTS allflows (src_ip TEXT, dst_ip TEXT)",
                    "CREATE TABLE IF NOT EXISTS dnsqueries (client_ip TEXT)",
                ]:
                    self.conn.execute(sql)
                self.assertTrue(function("AA:BB:CC:DD:EE:10"))
                self.assertIsNone(localhosts.get_localhost("192.0.2.40")["docker_host"])

    def test_missing_host_and_database_failures_are_not_successful(self):
        self.assertEqual(
            self.update({"icon": "DOCKER_CONTAINER"}, ip="192.0.2.99")[0], 404
        )
        with patch("src.database.localhosts.connect_to_db", return_value=None):
            self.assertEqual(self.update({"icon": "DOCKER_CONTAINER"})[0], 500)
            self.assertEqual(
                self.request("GET", "/api/localhosts/docker-hosts")[0], 500
            )
        with patch("src.database.common.connect_to_db", return_value=None):
            self.assertFalse(common.update_database_schema("22", "23"))

    def test_migration_preserves_existing_hosts_and_is_repeatable(self):
        self.conn.execute("DROP TABLE localhosts")
        self.conn.execute(
            "CREATE TABLE localhosts (ip_address TEXT PRIMARY KEY, icon TEXT)"
        )
        self.conn.execute(
            "INSERT INTO localhosts VALUES ('192.0.2.10', 'LINUX_SERVER')"
        )
        self.conn.commit()
        self.assertTrue(common.update_database_schema("22", "23"))
        columns = self.conn.execute("PRAGMA table_info(localhosts)").fetchall()
        self.assertEqual(
            [column[1] for column in columns], ["ip_address", "icon", "docker_host"]
        )
        rows = self.conn.execute("SELECT * FROM localhosts").fetchall()
        self.assertEqual(rows, [("192.0.2.10", "LINUX_SERVER", None)])
        self.assertTrue(common.migrate_configurations_schema22_to_schema23())
        self.assertEqual(
            self.conn.execute("PRAGMA table_info(localhosts)").fetchall(), columns
        )
        self.assertEqual(self.conn.execute("SELECT * FROM localhosts").fetchall(), rows)

    def test_upstream_dropdown_and_multiple_assignments(self):
        self.conn.executemany(
            "INSERT INTO localhosts (ip_address, mac_address, icon, local_description) VALUES (?, ?, ?, ?)",
            [
                ("192.0.2.1", None, "FIREWALL", "Firewall"),
                ("192.0.2.2", None, "NETWORK_SWITCH", "Switch"),
                ("192.0.2.3", None, "ROUTER", "Router"),
                ("192.0.2.4", "AA:BB:CC:DD:EE:04", "WIFI_ACCESS_POINT", "AP"),
                (None, "AA:BB:CC:DD:EE:05", "WIFI_ACCESS_POINT", "Mesh AP"),
            ],
        )
        status, devices = self.request("GET", "/api/localhosts/upstream-devices")
        self.assertEqual(status, 200)
        self.assertEqual(
            {device["icon"] for device in devices},
            {"FIREWALL", "NETWORK_SWITCH", "ROUTER", "WIFI_ACCESS_POINT"},
        )
        self.assertEqual(len(devices), 5)
        self.assertTrue(any(device["ip_address"] is None for device in devices))

        self.conn.execute(
            "UPDATE localhosts SET mac_address = 'AA:BB:CC:DD:EE:40', "
            "local_description = 'Original', management_link = 'https://device' "
            "WHERE ip_address = '192.0.2.40'"
        )
        expected = ["192.0.2.4", "AA:BB:CC:DD:EE:05"]
        self.assertEqual(
            self.update({"upstream_devices": ["AA:BB:CC:DD:EE:04", expected[1]]})[0],
            200,
        )
        host = self.request("GET", "/api/localhosts/192.0.2.40")[1]
        self.assertEqual(host["mac_address"], "AA:BB:CC:DD:EE:40")
        self.assertEqual(host["local_description"], "Original")
        self.assertEqual(host["management_link"], "https://device")
        self.assertEqual(self.update({"local_description": "Client"})[0], 200)
        self.assertEqual(
            self.request("GET", "/api/localhosts/192.0.2.40")[1]["upstream_devices"],
            expected,
        )
        self.assertEqual(
            next(
                host
                for host in self.request("GET", "/api/localhosts")[1]
                if host["ip_address"] == "192.0.2.40"
            )["upstream_devices"],
            expected,
        )
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["upstream_devices"], expected
        )
        self.assertEqual(
            localhosts.get_localhost_as_dict("192.0.2.40")["upstream_devices"], expected
        )
        self.assertEqual(self.update({"upstream_devices": []})[0], 200)
        self.assertEqual(localhosts.get_localhost("192.0.2.40")["upstream_devices"], [])

    def test_vpn_tunnel_classification_and_upstream_lifecycle(self):
        setup_devices_routes(self.app)
        status, categories = self.request("GET", "/api/devices")
        self.assertEqual(status, 200)
        self.assertIn("VPN_TUNNEL", categories)

        self.assertEqual(self.update({"icon": "VPN_TUNNEL"}, ip="192.0.2.30")[0], 200)
        status, devices = self.request("GET", "/api/localhosts/upstream-devices")
        self.assertEqual(status, 200)
        self.assertTrue(
            any(
                device["ip_address"] == "192.0.2.30" and device["icon"] == "VPN_TUNNEL"
                for device in devices
            )
        )
        self.assertEqual(self.update({"upstream_devices": ["192.0.2.30"]})[0], 200)
        self.assertEqual(
            self.update({"ip_address": "192.0.2.31"}, ip="192.0.2.30")[0], 200
        )
        self.assertEqual(
            self.request("GET", "/api/localhosts/192.0.2.40")[1]["upstream_devices"],
            ["192.0.2.31"],
        )
        self.assertEqual(self.update({"icon": "DESKTOP"}, ip="192.0.2.31")[0], 200)
        self.assertEqual(
            self.request("GET", "/api/localhosts/192.0.2.40")[1]["upstream_devices"],
            [],
        )

    def test_invalid_upstream_assignments_are_atomic(self):
        self.conn.execute(
            "INSERT INTO localhosts (ip_address, mac_address, icon) VALUES (?, ?, ?)",
            ("192.0.2.4", "AA:BB:CC:DD:EE:04", "WIFI_ACCESS_POINT"),
        )
        self.conn.execute(
            "UPDATE localhosts SET icon = 'ROUTER' WHERE ip_address = '192.0.2.40'"
        )
        self.conn.commit()
        before = self.conn.execute("SELECT * FROM localhosts").fetchall()
        for value in [
            None,
            "192.0.2.4",
            {},
            [None],
            [""],
            [123],
            ["192.0.2.99"],
            ["192.0.2.30"],
            ["192.0.2.40"],
            ["192.0.2.4", "AA:BB:CC:DD:EE:04"],
        ]:
            with self.subTest(value=value):
                status, body = self.update(
                    {"local_description": "Must not save", "upstream_devices": value}
                )
                self.assertEqual(status, 400, body)
                self.assertEqual(
                    self.conn.execute("SELECT * FROM localhosts").fetchall(), before
                )

    def test_upstream_rename_reclassification_and_deletion(self):
        self.conn.executemany(
            "INSERT INTO localhosts (ip_address, mac_address, icon) VALUES (?, ?, ?)",
            [
                ("192.0.2.4", "AA:BB:CC:DD:EE:04", "WIFI_ACCESS_POINT"),
                (None, "AA:BB:CC:DD:EE:05", "WIFI_ACCESS_POINT"),
            ],
        )
        self.assertEqual(
            self.update({"upstream_devices": ["192.0.2.4", "AA:BB:CC:DD:EE:05"]})[0],
            200,
        )
        self.assertEqual(
            self.update(
                {"ip_address": "192.0.2.5", "icon": "WIFI_ACCESS_POINT"}, ip="192.0.2.4"
            )[0],
            200,
        )
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["upstream_devices"],
            ["192.0.2.5", "AA:BB:CC:DD:EE:05"],
        )
        self.assertEqual(
            self.update({"local_description": "Mesh"}, ip="AA:BB:CC:DD:EE:05")[0], 200
        )
        self.assertIsNone(localhosts.get_localhost("AA:BB:CC:DD:EE:05")["ip_address"])
        self.assertEqual(
            self.update(
                {"ip_address": "192.0.2.6", "mac_address": "AA:BB:CC:DD:EE:05"},
                ip="AA:BB:CC:DD:EE:05",
            )[0],
            200,
        )
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["upstream_devices"],
            ["192.0.2.5", "192.0.2.6"],
        )
        self.assertEqual(self.update({"icon": "DESKTOP"}, ip="192.0.2.5")[0], 200)
        self.assertEqual(
            localhosts.get_localhost("192.0.2.40")["upstream_devices"], ["192.0.2.6"]
        )
        self.assertTrue(localhosts.delete_localhost("AA:BB:CC:DD:EE:05"))
        self.assertEqual(localhosts.get_localhost("192.0.2.40")["upstream_devices"], [])

    def test_upstream_api_deletion_and_failures(self):
        self.conn.execute(
            "INSERT INTO localhosts (ip_address, icon) VALUES ('192.0.2.4', 'ROUTER')"
        )
        self.assertEqual(self.update({"upstream_devices": ["192.0.2.4"]})[0], 200)
        for sql in [
            "CREATE TABLE IF NOT EXISTS alerts (ip_address TEXT)",
            "CREATE TABLE IF NOT EXISTS allflows (src_ip TEXT, dst_ip TEXT)",
            "CREATE TABLE IF NOT EXISTS dnsqueries (client_ip TEXT)",
        ]:
            self.conn.execute(sql)
        self.assertEqual(self.request("DELETE", "/api/localhosts/192.0.2.4")[0], 200)
        self.assertEqual(localhosts.get_localhost("192.0.2.40")["upstream_devices"], [])
        with patch("src.database.localhosts.connect_to_db", return_value=None):
            self.assertEqual(
                self.request("GET", "/api/localhosts/upstream-devices")[0], 500
            )
            self.assertEqual(self.request("GET", "/api/localhosts")[0], 500)
            self.assertEqual(self.request("GET", "/api/localhosts/192.0.2.40")[0], 500)
        self.conn.execute(
            "UPDATE localhosts SET upstream_devices = 'invalid' WHERE ip_address = '192.0.2.40'"
        )
        for path in ("/api/localhosts", "/api/localhosts/192.0.2.40"):
            self.assertEqual(self.request("GET", path)[0], 500)

    def test_upstream_migration_is_repeatable_and_preserves_rows(self):
        self.conn.execute("DROP TABLE localhosts")
        self.conn.execute(
            "CREATE TABLE localhosts (ip_address TEXT PRIMARY KEY, icon TEXT)"
        )
        self.conn.execute("INSERT INTO localhosts VALUES ('192.0.2.1', 'ROUTER')")
        self.conn.commit()
        self.assertTrue(common.update_database_schema("24", "25"))
        self.assertTrue(common.update_database_schema("24", "25"))
        self.assertEqual(
            self.conn.execute("SELECT * FROM localhosts").fetchall(),
            [("192.0.2.1", "ROUTER", "[]")],
        )
        with patch("src.database.common.connect_to_db", return_value=None):
            self.assertFalse(common.update_database_schema("24", "25"))

    def test_upstream_assignments_persist_across_connections(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "localhosts.db"
            with closing(sqlite3.connect(path)) as conn:
                with conn:
                    conn.executescript(CONST_CREATE_LOCALHOSTS_SQL)
                    conn.executemany(
                        "INSERT INTO localhosts (ip_address, icon) VALUES (?, ?)",
                        [("192.0.2.1", "ROUTER"), ("192.0.2.2", "DESKTOP")],
                    )
            with patch(
                "src.database.localhosts.connect_to_db",
                side_effect=lambda table: sqlite3.connect(path),
            ), patch(
                "src.database.localhosts.disconnect_from_db",
                side_effect=lambda conn: conn.close(),
            ):
                localhosts.classify_localhost(
                    "192.0.2.2", upstream_devices=["192.0.2.1"]
                )
                self.assertEqual(
                    localhosts.get_localhost("192.0.2.2")["upstream_devices"],
                    ["192.0.2.1"],
                )
                localhosts.classify_localhost("192.0.2.3", identifier="192.0.2.1")
                self.assertEqual(
                    localhosts.get_localhost("192.0.2.2")["upstream_devices"],
                    ["192.0.2.3"],
                )


if __name__ == "__main__":
    unittest.main()
