import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.const import CONST_CREATE_CONFIG_SQL, CONST_INSTALL_CONFIGS
from src.database import common


class DnsIntervalConfigurationTests(unittest.TestCase):
    def test_default_configuration_uses_shared_interval_only(self):
        defaults = dict(CONST_INSTALL_CONFIGS)

        self.assertEqual(defaults["PiholeFetchInterval"], "3600")
        self.assertNotIn("MirenFetchInterval", defaults)

    def test_startup_removes_obsolete_interval_and_preserves_shared_setting(self):
        for site_config in (False, True):
            with self.subTest(site_config=site_config):
                conn = sqlite3.connect(":memory:")
                self.addCleanup(conn.close)
                conn.executescript(CONST_CREATE_CONFIG_SQL)
                conn.executemany(
                    "INSERT INTO configuration (key, value) VALUES (?, ?)",
                    [("PiholeFetchInterval", 900), ("MirenFetchInterval", 7200)],
                )
                conn.commit()
                site_defaults = SimpleNamespace(
                    CONST_DEFAULT_CONFIGS=[
                        ("PiholeFetchInterval", "3600"),
                        ("MirenFetchInterval", "7200"),
                    ]
                )
                with (
                    patch.object(common, "connect_to_db", return_value=conn),
                    patch.object(common, "disconnect_from_db"),
                    patch.object(
                        common.importlib, "import_module", return_value=site_defaults
                    ),
                    patch.object(common, "log_info"),
                ):
                    initialize = (
                        common.init_configurations_from_sitepy
                        if site_config
                        else common.init_configurations_from_variable
                    )
                    for _ in range(2):
                        settings = initialize()
                        self.assertEqual(settings["PiholeFetchInterval"], 900)
                        self.assertNotIn("MirenFetchInterval", settings)

                self.assertIsNone(
                    conn.execute(
                        "SELECT value FROM configuration WHERE key = ?",
                        ("MirenFetchInterval",),
                    ).fetchone()
                )
