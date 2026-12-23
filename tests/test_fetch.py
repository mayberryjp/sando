import logging
import os
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import call, patch

from src.integrations import ipasn
from src.processes import fetch


class StopFetch(BaseException):
    pass


class DnsFetchTests(unittest.TestCase):
    def run_fetch(self, configs):
        with (
            patch.object(fetch, "get_config_settings", side_effect=configs),
            patch.object(fetch, "get_miren_dns_logs") as miren,
            patch.object(fetch, "get_pihole_ftl_logs") as pihole,
            patch.object(fetch, "get_adguard_dns_logs") as adguard,
            patch.object(fetch, "log_info"),
            patch.object(fetch, "log_error") as log_error,
            patch.object(
                fetch.time,
                "sleep",
                side_effect=[None] * (len(configs) - 1) + [StopFetch],
            ) as sleep,
        ):
            with self.assertRaises(StopFetch):
                fetch.dns_logs_thread()
            log_error.assert_not_called()
        return miren, pihole, adguard, sleep

    def test_all_integrations_use_shared_interval(self):
        config = {
            "PiholeFetchInterval": 900,
            "MirenFetchInterval": 7200,
            "StoreMirenDnsQueryHistory": 1,
            "StorePiHoleDnsQueryHistory": 1,
            "StoreAdGuardDnsQueryHistory": 1,
            "PiHoleDnsFetchRecordSize": 500,
        }

        miren, pihole, adguard, sleep = self.run_fetch([config])

        miren.assert_called_once_with(900, config)
        pihole.assert_called_once_with(500, config)
        adguard.assert_called_once_with(500, config)
        sleep.assert_called_once_with(900)

    def test_default_interval_is_one_hour(self):
        config = {"StoreMirenDnsQueryHistory": 1}

        miren, _, _, sleep = self.run_fetch([config])

        miren.assert_called_once_with(3600, config)
        sleep.assert_called_once_with(3600)

    def test_interval_refreshes_with_configuration(self):
        configs = [
            {"StoreMirenDnsQueryHistory": 1, "PiholeFetchInterval": 900},
            {"StoreMirenDnsQueryHistory": 1, "PiholeFetchInterval": 1800},
        ]

        miren, _, _, sleep = self.run_fetch(configs)

        self.assertEqual(
            miren.call_args_list, [call(900, configs[0]), call(1800, configs[1])]
        )
        self.assertEqual(sleep.call_args_list, [call(900), call(1800)])

    def test_disabled_miren_does_not_fetch(self):
        miren, _, _, sleep = self.run_fetch([{"PiholeFetchInterval": 900}])

        miren.assert_not_called()
        sleep.assert_called_once_with(900)


class ReferenceFetchTests(unittest.TestCase):
    def test_failed_reference_refreshes_are_not_logged_as_successful(self):
        config = {
            "ImportAsnDatabase": 1,
            "TorFlowDetection": 1,
            "ReputationListDetection": 1,
            "ImportServicesList": 1,
        }
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(fetch, "get_config_settings", return_value=config)
            )
            stack.enter_context(patch.object(fetch.threading, "Thread"))
            stack.enter_context(
                patch.object(fetch.time, "sleep", side_effect=StopFetch)
            )
            for name in (
                "delete_old_traffic_stats",
                "delete_aged_dbperformance",
                "create_dns_key_value",
                "check_and_insert_new_release_action",
            ):
                stack.enter_context(patch.object(fetch, name))
            stack.enter_context(
                patch.object(
                    fetch, "bulk_populate_master_flow_view", return_value=False
                )
            )
            for name in (
                "create_asn_database",
                "update_tor_nodes",
                "import_reputation_list",
                "create_services_db",
                "create_geolocation_db",
            ):
                stack.enter_context(patch.object(fetch, name, return_value=False))
            info = stack.enter_context(patch.object(fetch, "log_info"))
            warn = stack.enter_context(patch.object(fetch, "log_warn"))
            with self.assertRaises(StopFetch):
                fetch.main()
        self.assertEqual(warn.call_count, 6)
        messages = [entry.args[1] for entry in info.call_args_list]
        for dataset in (
            "IP2ASN",
            "Tor node list",
            "Reputation list",
            "Services list",
            "Geolocation",
            "Populating Explore Master Flow Table",
        ):
            self.assertFalse(
                any(
                    dataset in message and "finished" in message for message in messages
                )
            )


class AsnDownloadFailureTests(unittest.TestCase):
    def test_final_error_includes_last_download_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir, ExitStack() as stack:
            stack.enter_context(patch.object(ipasn, "ASN_DOWNLOAD_MAX_ATTEMPTS", 2))
            stack.enter_context(
                patch.object(
                    ipasn.requests,
                    "get",
                    side_effect=ipasn.requests.ConnectionError("DNS lookup timed out"),
                )
            )
            stack.enter_context(patch.object(ipasn.time, "sleep"))
            stack.enter_context(patch.object(ipasn, "log_warn"))
            log_error = stack.enter_context(patch.object(ipasn, "log_error"))
            result = ipasn._download_with_resume(
                "https://example.invalid/asn.zip",
                os.path.join(temp_dir, "asn.zip"),
                logging.getLogger(__name__),
            )

        self.assertIsNone(result)
        log_error.assert_called_once()
        self.assertIn("DNS lookup timed out", log_error.call_args.args[1])
