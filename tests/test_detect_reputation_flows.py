import ipaddress
import json
import unittest
from unittest.mock import patch

from src.detect.detect_reputation_flows import detect_reputation_flows


class ReputationFlowDetectionTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "LocalNetworks": json.dumps(
                [{"cidr": "10.0.0.0/24"}, {"cidr": "2001:db8:1::/64"}]
            ),
            "ReputationListDetection": 1,
        }
        for target in (
            "src.detect.detect_reputation_flows.log_info",
            "src.database.configuration.log_warn",
        ):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)

    def row(self, src, dst):
        return [src, dst, 55000, 443, 6, 3, 300, None, None, None, 1, ""]

    def reputation(self, cidr):
        network = ipaddress.ip_network(cidr)
        return [
            (
                str(network),
                int(network.network_address),
                int(network.broadcast_address),
                network.prefixlen,
            )
        ]

    def test_other_network_subnets_override_broader_reputation_ranges(self):
        self.config["OtherNetworks"] = (
            " IPv4 = 192.0.2.42/25 , IPv6 = 2001:db8:2:1::42/64 , "
        )
        for src, excluded, other, reputation in (
            ("10.0.0.10", "192.0.2.40", "192.0.2.200", "192.0.2.0/24"),
            (
                "2001:db8:1::10",
                "2001:db8:2:1::20",
                "2001:db8:2:2::20",
                "2001:db8:2::/48",
            ),
        ):
            with self.subTest(src=src), patch(
                "src.detect.detect_reputation_flows.handle_alert"
            ) as alert:
                excluded_row = self.row(src, excluded)
                other_row = self.row(src, other)
                detect_reputation_flows(
                    [excluded_row, other_row], self.config, self.reputation(reputation)
                )
                alert.assert_called_once()
                self.assertIs(alert.call_args.args[4], other_row)
                self.assertEqual(alert.call_args.args[6:8], (other, reputation))

    def test_changes_apply_immediately_to_the_same_cached_reputation_data(self):
        row = self.row("10.0.0.10", "192.0.2.40")
        cached_data = self.reputation("192.0.2.0/24")
        for excluded, calls in (("", 1), ("TRUSTED=192.0.2.0/24", 0), ("", 1)):
            with self.subTest(excluded=excluded), patch(
                "src.detect.detect_reputation_flows.handle_alert"
            ) as alert:
                self.config["OtherNetworks"] = excluded
                detect_reputation_flows([row], self.config, cached_data)
                self.assertEqual(alert.call_count, calls)

    def test_missing_empty_or_unrelated_exclusions_do_not_suppress_alerts(self):
        for excluded in (None, "", " , ", "LOCAL=10.0.0.0/24", "IPv6=2001:db8::/32"):
            with self.subTest(excluded=excluded), patch(
                "src.detect.detect_reputation_flows.handle_alert"
            ) as alert:
                config = dict(self.config)
                if excluded is not None:
                    config["OtherNetworks"] = excluded
                detect_reputation_flows(
                    [self.row("10.0.0.10", "192.0.2.40")],
                    config,
                    self.reputation("192.0.2.0/24"),
                )
                alert.assert_called_once()

    def test_invalid_entries_are_logged_without_losing_valid_exclusions(self):
        self.config["OtherNetworks"] = (
            "missing-name-separator, BAD=not-a-network, VALID=192.0.2.0/25"
        )
        with patch("src.database.configuration.log_warn") as warning, patch(
            "src.detect.detect_reputation_flows.handle_alert"
        ) as alert:
            detect_reputation_flows(
                [self.row("10.0.0.10", "192.0.2.40")],
                self.config,
                self.reputation("192.0.2.0/24"),
            )
        alert.assert_not_called()
        self.assertEqual(warning.call_count, 2)

    def test_invalid_setting_types_are_logged_without_suppressing_alerts(self):
        for value in (None, ["TRUSTED=192.0.2.0/24"]):
            with self.subTest(value=value), patch(
                "src.database.configuration.log_warn"
            ) as warning, patch(
                "src.detect.detect_reputation_flows.handle_alert"
            ) as alert:
                detect_reputation_flows(
                    [self.row("10.0.0.10", "192.0.2.40")],
                    dict(self.config, OtherNetworks=value),
                    self.reputation("192.0.2.0/24"),
                )
                warning.assert_called_once()
                alert.assert_called_once()

    def test_single_addresses_and_wider_ranges_are_all_matched(self):
        data = []
        for cidr in ("192.0.2.0/24", "198.51.100.7/32", "198.51.100.9/32"):
            data += self.reputation(cidr)
        data += self.reputation("2001:db8:2::5/128")
        data += self.reputation("2001:db8:3::/48")
        rows = [
            self.row("10.0.0.10", dst)
            for dst in (
                "192.0.2.77",  # inside the wide range
                "198.51.100.7",  # single address
                "198.51.100.8",  # between two single addresses
                "198.51.100.9",  # single address after a gap
                "203.0.113.1",  # not listed
            )
        ] + [
            self.row("2001:db8:1::10", dst)
            for dst in ("2001:db8:2::5", "2001:db8:3::99", "2001:db8:2::6")
        ]
        with patch("src.detect.detect_reputation_flows.handle_alert") as alert:
            detect_reputation_flows(rows, self.config, data)
        self.assertEqual(
            [call.args[6] for call in alert.call_args_list],
            [
                "192.0.2.77",
                "198.51.100.7",
                "198.51.100.9",
                "2001:db8:2::5",
                "2001:db8:3::99",
            ],
        )
        self.assertEqual(
            [call.args[7] for call in alert.call_args_list],
            [
                "192.0.2.0/24",
                "198.51.100.7/32",
                "198.51.100.9/32",
                "2001:db8:2::5/128",
                "2001:db8:3::/48",
            ],
        )

    def test_address_inside_a_range_after_a_nested_single_address_is_matched(self):
        data = self.reputation("192.0.2.0/24") + self.reputation("192.0.2.5/32")
        with patch("src.detect.detect_reputation_flows.handle_alert") as alert:
            detect_reputation_flows(
                [self.row("10.0.0.10", "192.0.2.200")], self.config, data
            )
        alert.assert_called_once()


if __name__ == "__main__":
    unittest.main()
