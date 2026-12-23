import ipaddress
import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import Mock, call, patch

import requests

from src import const
from src.database import core
from src.database.geolocation import get_all_geolocations, replace_geolocation_records
from src.database.ipasn import replace_asn_records
from src.database.reputation import (
    get_all_reputation_records,
    replace_reputation_records,
)
from src.database.services import create_services_db, replace_services_records
from src.database.tornodes import replace_tor_nodes
from src.integrations import geolocation, ipasn, reputation, services, tor


class ReferenceSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.schemas = {
            "reputationlist": const.CONST_CREATE_REPUTATIONLIST_SQL,
            "geolocation": const.CONST_CREATE_GEOLOCATION_SQL,
            "ipasn": const.CONST_CREATE_IPASN_SQL,
            "services": const.CONST_CREATE_SERVICES_SQL,
            "tornodes": const.CONST_CREATE_TORNODES_SQL,
        }
        self.mapping = {table: str(self.root / f"{table}.db") for table in self.schemas}
        self.writers = {
            "reputationlist": replace_reputation_records,
            "geolocation": replace_geolocation_records,
            "ipasn": replace_asn_records,
            "services": replace_services_records,
            "tornodes": replace_tor_nodes,
        }
        self.initial = {
            "reputationlist": [self.network_row("198.51.100.0/24", prefix=True)],
            "geolocation": [(*self.network_row("198.51.100.0/24"), "Old Country")],
            "ipasn": [(*self.network_row("198.51.100.0/24"), "1", "Old ISP")],
            "services": [(9999, "tcp", "old", "Old service")],
            "tornodes": ["198.51.100.1"],
        }
        for table, schema in self.schemas.items():
            with closing(sqlite3.connect(self.mapping[table])) as conn, conn:
                conn.executescript(schema)
        self.addCleanup(patch.stopall)
        patch.object(core, "TABLE_DB_MAP", self.mapping).start()
        for module in (core, reputation, geolocation, ipasn, services, tor):
            patch.object(module, "log_error").start()
        for table, rows in self.initial.items():
            self.assertTrue(self.writers[table](rows))

    @staticmethod
    def network_row(cidr, prefix=False):
        net = ipaddress.ip_network(cidr)
        return (
            str(net),
            int(net.network_address),
            int(net.broadcast_address),
            net.prefixlen if prefix else int(net.netmask),
        )

    def records(self, table):
        with closing(sqlite3.connect(self.mapping[table])) as conn:
            return conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()

    def test_reference_readers_reject_corruption_with_table_key_and_field(self):
        readers = {
            "geolocation": get_all_geolocations,
            "reputationlist": get_all_reputation_records,
        }
        corruptions = (
            ("network", "2602:ffe\x14:c9a::/47"),
            ("start_ip", "v6\x1a2602ffe40c9a00000000000000000000"),
            ("start_ip", "v6:2602ffe40c9a00000000000000000001"),
            ("end_ip", None),
            ("netmask", -1),
        )
        for table, reader in readers.items():
            for field, value in corruptions:
                with self.subTest(table=table, field=field, value=value):
                    row = self.network_row(
                        "2602:ffe4:c9a::/47", prefix=table == "reputationlist"
                    )
                    rows = [self.initial[table][0], row]
                    if table == "geolocation":
                        rows[1] = (*row, "United States")
                    self.assertTrue(self.writers[table](rows))
                    with closing(sqlite3.connect(self.mapping[table])) as conn, conn:
                        conn.execute(
                            f"UPDATE {table} SET {field} = ? WHERE network = ?",
                            (value, row[0]),
                        )
                    before = self.records(table)
                    with self.assertRaises(ValueError) as error:
                        reader()
                    message = str(error.exception)
                    self.assertIn(table, message)
                    self.assertIn("network=", message)
                    self.assertIn(f"field={field}", message)
                    self.assertIn(repr(value), message)
                    self.assertEqual(self.records(table), before)

    def test_reference_readers_preserve_ipv4_ipv6_and_legacy_prefix_masks(self):
        geo_rows = [
            (*self.network_row("198.51.100.0/24"), "IPv4"),
            (*self.network_row("2001:db8::/32"), "IPv6"),
            (*self.network_row("224.0.0.0/4", prefix=True), "Multicast"),
        ]
        reputation_rows = [
            self.network_row(cidr, prefix=True)
            for cidr in ("198.51.100.0/24", "2001:db8::/32")
        ]
        self.assertTrue(replace_geolocation_records(geo_rows))
        self.assertTrue(replace_reputation_records(reputation_rows))
        self.assertCountEqual(get_all_geolocations(), geo_rows)
        self.assertCountEqual(get_all_reputation_records(), reputation_rows)

    def import_feed(
        self,
        table,
        payload=None,
        download_error=False,
        exclusions="",
        other_networks=(),
    ):
        with ExitStack() as stack:
            if table == "ipasn":
                stack.enter_context(
                    patch.object(ipasn, "CONST_IPASN_DB", self.mapping[table])
                )
                stack.enter_context(
                    patch.object(ipasn, "_get_remote_etag", return_value=None)
                )
                stack.enter_context(
                    patch.object(
                        ipasn,
                        "_download_with_resume",
                        return_value=None if download_error else "new-etag",
                    )
                )
                stack.enter_context(patch.object(ipasn.zipfile, "ZipFile"))
                data = (
                    payload
                    if payload is not None
                    else {
                        "64500": {
                            "ipv4": ["192.0.2.0/24"],
                            "ipv6": ["2001:db8::/32"],
                            "organization": {"name": "New ISP"},
                        }
                    }
                )
                (self.root / "asn_full.json").write_text(
                    json.dumps(data), encoding="utf-8"
                )
                return ipasn.create_asn_database()

            response = Mock()
            response.status_code = 200
            get = stack.enter_context(
                patch.object(requests, "get", return_value=response)
            )
            if download_error:
                get.side_effect = requests.ConnectionError("Download failed")

            if table == "geolocation":
                stack.enter_context(
                    patch.object(
                        geolocation, "CONST_GEOLOCATION_DB", self.mapping[table]
                    )
                )
                stack.enter_context(
                    patch.object(geolocation, "SITE", "Local Site", create=True)
                )
                stack.enter_context(
                    patch.object(
                        geolocation,
                        "get_config_settings",
                        return_value={"MaxMindAPIKey": "test"},
                    )
                )
                stack.enter_context(
                    patch.object(
                        geolocation,
                        "get_local_network_cidrs",
                        return_value=["10.0.0.0/24"],
                    )
                )
                stack.enter_context(
                    patch.object(
                        geolocation, "get_other_networks", return_value=other_networks
                    )
                )
                # Exercise the supported cached-CSV fallback without network or ZIP I/O.
                response.status_code = 503
                if not download_error:
                    files = (
                        payload
                        if payload is not None
                        else (
                            "geoname_id,country_name\n1,New Country\n",
                            "network,geoname_id\n192.0.2.0/24,1\n",
                            "network,geoname_id\n2001:db8::/32,1\n",
                        )
                    )
                    for name, text in zip(
                        (
                            "GeoLite2-Country-Locations-en.csv",
                            "GeoLite2-Country-Blocks-IPv4.csv",
                            "GeoLite2-Country-Blocks-IPv6.csv",
                        ),
                        files,
                    ):
                        (self.root / name).write_text(text, encoding="utf-8")
                return geolocation.create_geolocation_db()
            if table == "reputationlist":
                response.text = (
                    payload if payload is not None else "192.0.2.0/24\n2001:db8::/32\n"
                )
                return reputation.import_reputation_list(
                    {"ReputationListRemove": exclusions}
                )
            if table == "services":
                response.text = (
                    payload
                    if payload is not None
                    else (
                        "Service Name,Port Number,Transport Protocol,Description\n"
                        "https,443,tcp,New service\n"
                        "range,100-200,tcp,Ignored range\n"
                    )
                )
                return services.create_services_db()
            response.text = (
                payload if payload is not None else "192.0.2.1\n2001:db8::1\n"
            )
            return tor.update_tor_nodes({})

    def test_multiple_reputation_urls_merge_deduplicate_and_apply_exclusions(self):
        first_url = "https://example.invalid/first"
        second_url = "https://example.invalid/second"
        feeds = [
            Mock(text="# first\n192.0.2.0/24\n198.51.100.0/24\n"),
            Mock(text="192.0.2.0/24\n2001:db8::/32\n"),
        ]
        with patch.object(reputation.requests, "get", side_effect=feeds) as get:
            self.assertTrue(
                reputation.import_reputation_list(
                    {
                        "ReputationUrl": f" {first_url}, , {second_url}, {first_url}, ",
                        "ReputationListRemove": "198.51.100.0/24",
                    }
                )
            )
        self.assertEqual(
            get.call_args_list,
            [call(first_url, timeout=60), call(second_url, timeout=60)],
        )
        self.assertEqual(
            {row[0] for row in self.records("reputationlist")},
            {"192.0.2.0/24", "2001:db8::/32"},
        )
        for response in feeds:
            response.raise_for_status.assert_called_once_with()

    def test_any_failed_reputation_feed_preserves_the_entire_previous_snapshot(self):
        first_url = "https://example.invalid/first"
        second_url = "https://example.invalid/second"
        http_error = Mock(text="192.0.2.0/24\n")
        http_error.raise_for_status.side_effect = requests.HTTPError("503")
        failures = [
            requests.ConnectionError("Download failed"),
            http_error,
            Mock(text="2001:db8::/32\ninvalid-network\n"),
            Mock(text="# empty\n"),
        ]
        before = self.records("reputationlist")
        for failure in failures:
            with self.subTest(failure=failure), patch.object(
                reputation.requests,
                "get",
                side_effect=[Mock(text="192.0.2.0/24\n"), failure],
            ), patch.object(
                reputation, "replace_reputation_records"
            ) as replace, patch.object(
                reputation,
                "log_error",
            ) as error:
                self.assertFalse(
                    reputation.import_reputation_list(
                        {
                            "ReputationUrl": f"{first_url},{second_url}",
                        }
                    )
                )
                replace.assert_not_called()
                self.assertIn(second_url, error.call_args.args[1])
                self.assertEqual(self.records("reputationlist"), before)

    def test_empty_reputation_url_configuration_preserves_snapshot(self):
        before = self.records("reputationlist")
        for urls in ("", " ", ", ,"):
            with self.subTest(urls=urls), patch.object(
                reputation.requests, "get"
            ) as get:
                self.assertFalse(
                    reputation.import_reputation_list({"ReputationUrl": urls})
                )
                get.assert_not_called()
                self.assertEqual(self.records("reputationlist"), before)

    def test_multiple_valid_reputation_feeds_can_all_be_excluded(self):
        with patch.object(
            reputation.requests,
            "get",
            side_effect=[
                Mock(text="198.51.100.0/24\n"),
                Mock(text="2001:db8::/32\n"),
            ],
        ):
            self.assertTrue(
                reputation.import_reputation_list(
                    {
                        "ReputationUrl": "https://example.invalid/first,https://example.invalid/second",
                        "ReputationListRemove": "198.51.100.0/24,2001:db8::/32",
                    }
                )
            )
        self.assertEqual(self.records("reputationlist"), [])

    def test_successful_refresh_removes_stale_entries_and_preserves_ipv6(self):
        expected_keys = {
            "reputationlist": {"192.0.2.0/24", "2001:db8::/32"},
            "geolocation": {
                "192.0.2.0/24",
                "2001:db8::/32",
                "10.0.0.0/24",
                "224.0.0.0/4",
                "ff00::/8",
            },
            "ipasn": {"192.0.2.0/24", "2001:db8::/32"},
            "services": {443},
            "tornodes": {"192.0.2.1", "2001:db8::1"},
        }
        for table in self.schemas:
            with self.subTest(table=table):
                self.assertTrue(self.import_feed(table))
                rows = self.records(table)
                self.assertEqual({row[0] for row in rows}, expected_keys[table])
                if table in ("reputationlist", "geolocation", "ipasn"):
                    ipv6 = next(row for row in rows if row[0] == "2001:db8::/32")
                    self.assertEqual(ipv6[1], "v6:20010db8000000000000000000000000")
                # Re-importing the same feed must not add rows.
                self.assertTrue(self.import_feed(table))
                if table == "tornodes":
                    self.assertEqual(
                        {row[0] for row in self.records(table)}, expected_keys[table]
                    )
                else:
                    self.assertEqual(self.records(table), rows)

    def test_existing_country_isp_and_service_metadata_are_updated(self):
        for table in ("geolocation", "ipasn", "services"):
            with self.subTest(table=table):
                self.assertTrue(self.import_feed(table))
                rows = self.records(table)
                if table == "geolocation":
                    old = [
                        (row[0], row[1], row[2], row[3], "Old label") for row in rows
                    ]
                elif table == "ipasn":
                    old = [
                        (row[0], row[1], row[2], row[3], "1", "Old ISP") for row in rows
                    ]
                else:
                    old = [(443, "tcp", "old", "Old description")]
                # Use raw SQLite rows here; the domain writers expect decoded IP integers.
                with closing(sqlite3.connect(self.mapping[table])) as conn, conn:
                    conn.execute(f"DELETE FROM {table}")
                    conn.executemany(
                        f"INSERT INTO {table} VALUES ({','.join('?' for _ in old[0])})",
                        old,
                    )
                self.assertTrue(self.import_feed(table))
                self.assertEqual(self.records(table), rows)

    def test_maxmind_local_and_other_labels_override_country_and_refresh(self):
        self.assertTrue(
            self.import_feed(
                "geolocation",
                other_networks=[
                    ("Remote Site", "192.0.2.0/24"),
                    ("Other Local", "10.0.0.0/24"),
                ],
            )
        )
        labels = {row[0]: row[-1] for row in self.records("geolocation")}
        self.assertEqual(labels["192.0.2.0/24"], "Remote Site")
        self.assertEqual(labels["10.0.0.0/24"], "Other Local")
        self.assertTrue(self.import_feed("geolocation"))
        labels = {row[0]: row[-1] for row in self.records("geolocation")}
        self.assertEqual(labels["192.0.2.0/24"], "New Country")
        self.assertEqual(labels["10.0.0.0/24"], "Local Site")

    def test_iana_reserved_ports_with_empty_protocol_are_preserved(self):
        payload = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            ",51,,Reserved\nhttps,443,tcp,HTTPS\n"
        )
        self.assertTrue(self.import_feed("services", payload))
        self.assertEqual(
            self.records("services"),
            [(51, "", "", "Reserved"), (443, "tcp", "https", "HTTPS")],
        )

    def test_empty_and_malformed_feeds_preserve_previous_snapshots(self):
        payloads = {
            "reputationlist": ["# empty\n", "192.0.2.0/24\nnot-a-network\n"],
            "geolocation": [
                (
                    "geoname_id,country_name\n",
                    "network,geoname_id\n",
                    "network,geoname_id\n",
                ),
                (
                    "geoname_id,country_name\n1,Country\n",
                    "network,geoname_id\n192.0.2.0/24,1\n",
                    "network,geoname_id\n",
                ),
                (
                    "geoname_id,country_name\n1,Country\n",
                    "network,geoname_id\n192.0.2.0/24,1\nbad,1\n",
                    "network,geoname_id\n2001:db8::/32,1\n",
                ),
            ],
            "ipasn": [{}, {"64500": {"ipv4": ["192.0.2.0/24", "bad"]}}],
            "services": [
                "Service Name,Port Number,Transport Protocol,Description\n",
                "Service Name,Port Number,Transport Protocol,Description\nhttps,443,tcp,Good\nbad,invalid,tcp,Bad\n",
            ],
            "tornodes": ["\n", "192.0.2.1\nnot-an-ip\n"],
        }
        for table, feeds in payloads.items():
            before = self.records(table)
            for payload in feeds:
                with self.subTest(table=table, payload=payload):
                    self.assertFalse(self.import_feed(table, payload))
                    self.assertEqual(self.records(table), before)
                    if table == "ipasn":
                        self.assertFalse((self.root / "asn_full.etag").exists())

    def test_download_failures_preserve_previous_snapshots(self):
        for table in self.schemas:
            with self.subTest(table=table):
                before = self.records(table)
                self.assertFalse(self.import_feed(table, download_error=True))
                self.assertEqual(self.records(table), before)

    def test_write_failure_rolls_back_delete_and_partial_inserts(self):
        for table in self.schemas:
            with self.subTest(table=table):
                before = self.records(table)
                with closing(sqlite3.connect(self.mapping[table])) as conn, conn:
                    conn.execute(
                        f"""CREATE TRIGGER fail_second_insert BEFORE INSERT ON {table}
                            WHEN (SELECT COUNT(*) FROM {table}) = 1
                            BEGIN SELECT RAISE(ABORT, 'Simulated write failure'); END"""
                    )
                payload = None
                if table == "services":
                    payload = (
                        "Service Name,Port Number,Transport Protocol,Description\n"
                        "https,443,tcp,HTTPS\ndns,53,udp,DNS\n"
                    )
                self.assertFalse(self.import_feed(table, payload))
                self.assertEqual(self.records(table), before)
                if table == "ipasn":
                    self.assertFalse((self.root / "asn_full.etag").exists())

    def test_readers_never_observe_an_empty_or_partial_snapshot(self):
        for table, writer in self.writers.items():
            with self.subTest(table=table):
                before = self.records(table)
                observed = []

                def rows():
                    observed.append(self.records(table))
                    yield self.initial[table][0]
                    observed.append(self.records(table))

                self.assertTrue(writer(rows()))
                self.assertEqual(observed, [before, before])

    def test_reputation_exclusions_can_clear_a_valid_snapshot(self):
        self.assertTrue(
            self.import_feed(
                "reputationlist", "198.51.100.0/24\n", exclusions="198.51.100.0/24, "
            )
        )
        self.assertEqual(self.records("reputationlist"), [])
        self.assertTrue(self.import_feed("reputationlist"))
        before = self.records("reputationlist")
        self.assertFalse(self.import_feed("reputationlist", exclusions="invalid"))
        self.assertEqual(self.records("reputationlist"), before)

    def test_missing_ipv6_maxmind_file_preserves_snapshot(self):
        self.assertTrue(self.import_feed("geolocation"))
        before = self.records("geolocation")
        (self.root / "GeoLite2-Country-Blocks-IPv6.csv").unlink()
        self.assertFalse(self.import_feed("geolocation", download_error=True))
        self.assertEqual(self.records("geolocation"), before)

    def test_asn_etag_advances_only_after_success_and_skips_unchanged_feed(self):
        etag = self.root / "asn_full.etag"
        etag.write_text("old-etag", encoding="utf-8")
        self.assertFalse(self.import_feed("ipasn", {}))
        self.assertEqual(etag.read_text(encoding="utf-8"), "old-etag")
        self.assertTrue(self.import_feed("ipasn"))
        self.assertEqual(etag.read_text(encoding="utf-8"), "new-etag")
        with patch.object(ipasn, "CONST_IPASN_DB", self.mapping["ipasn"]), patch.object(
            ipasn, "_get_remote_etag", return_value="new-etag"
        ), patch.object(ipasn, "_download_with_resume") as download:
            self.assertTrue(ipasn.create_asn_database())
            download.assert_not_called()

    def test_legacy_services_entry_point_uses_snapshot_importer(self):
        with patch.object(
            services, "create_services_db", return_value=False
        ) as importer:
            self.assertFalse(create_services_db())
            importer.assert_called_once_with()
