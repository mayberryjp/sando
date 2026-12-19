import ipaddress
import json
import unittest
from unittest.mock import patch

from src.detect import detect_reputation_flows as reputation_detector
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

    def test_ranges_are_ordered_numerically_not_by_cidr_text(self):
        for source, destination, cidrs in (
            ("10.0.0.10", "192.0.2.77", ("192.0.10.0/24", "192.0.2.0/24")),
            (
                "2001:db8:1::10",
                "2001:db8:2::77",
                ("2001:db8:10::/48", "2001:db8:2::/48"),
            ),
        ):
            with self.subTest(destination=destination), patch.object(
                reputation_detector, "handle_alert"
            ) as alert:
                data = [entry for cidr in cidrs for entry in self.reputation(cidr)]
                detect_reputation_flows(
                    [self.row(source, destination)], self.config, data
                )
                alert.assert_called_once()
                self.assertEqual(alert.call_args.args[6:8], (destination, cidrs[1]))

    def test_nested_ranges_do_not_hide_a_wider_matching_range(self):
        for source, destination, cidrs in (
            ("10.0.0.10", "192.0.2.200", ("192.0.2.5/32", "192.0.2.0/24")),
            (
                "2001:db8:1::10",
                "2001:db8:2::ffff",
                ("2001:db8:2::5/128", "2001:db8:2::/48"),
            ),
            ("10.0.0.10", "192.0.2.200", ("192.0.2.0/25", "192.0.2.0/24")),
        ):
            with self.subTest(cidrs=cidrs), patch.object(
                reputation_detector, "handle_alert"
            ) as alert:
                data = [entry for cidr in cidrs for entry in self.reputation(cidr)]
                detect_reputation_flows(
                    [self.row(source, destination)], self.config, data
                )
                alert.assert_called_once()
                self.assertEqual(alert.call_args.args[7], cidrs[1])

    def test_inclusive_range_boundaries_single_addresses_and_gaps(self):
        for source, cidrs, destinations, expected in (
            (
                "10.0.0.10",
                ("192.0.2.4/30", "192.0.2.10/32"),
                (
                    "192.0.2.3",
                    "192.0.2.4",
                    "192.0.2.7",
                    "192.0.2.8",
                    "192.0.2.10",
                    "192.0.2.11",
                ),
                ("192.0.2.4", "192.0.2.7", "192.0.2.10"),
            ),
            (
                "2001:db8:1::10",
                ("2001:db8:2::4/126", "2001:db8:2::a/128"),
                (
                    "2001:db8:2::3",
                    "2001:db8:2::4",
                    "2001:db8:2::7",
                    "2001:db8:2::8",
                    "2001:db8:2::a",
                    "2001:db8:2::b",
                ),
                ("2001:db8:2::4", "2001:db8:2::7", "2001:db8:2::a"),
            ),
        ):
            with self.subTest(source=source), patch.object(
                reputation_detector, "handle_alert"
            ) as alert:
                data = [entry for cidr in cidrs for entry in self.reputation(cidr)]
                detect_reputation_flows(
                    [self.row(source, destination) for destination in destinations],
                    self.config,
                    data,
                )
                self.assertEqual(
                    tuple(call.args[6] for call in alert.call_args_list), expected
                )

    def test_address_families_and_inbound_traffic_do_not_match(self):
        data = self.reputation("192.0.2.5/32") + self.reputation("::c000:206/128")
        rows = [
            self.row("2001:db8:1::10", "::c000:205"),
            self.row("10.0.0.10", "192.0.2.6"),
            self.row("192.0.2.5", "10.0.0.10"),
        ]
        with patch.object(reputation_detector, "handle_alert") as alert:
            detect_reputation_flows(rows, self.config, data)
        alert.assert_not_called()
        with patch.object(reputation_detector, "handle_alert") as alert:
            detect_reputation_flows(
                [self.row("10.0.0.10", "192.0.2.5")], self.config, []
            )
        alert.assert_not_called()

    def test_large_list_is_not_reparsed_for_every_flow(self):
        base = int(ipaddress.ip_address("198.18.0.0"))
        data = [
            (
                f"{ipaddress.ip_address(base + offset)}/32",
                base + offset,
                base + offset,
                32,
            )
            for offset in range(35000)
        ]
        with patch.object(reputation_detector, "handle_alert") as alert, patch.object(
            reputation_detector.ipaddress, "ip_network", wraps=ipaddress.ip_network
        ) as parse:
            detect_reputation_flows(
                [self.row("10.0.0.10", "203.0.113.1") for _ in range(200)],
                self.config,
                data,
            )
        alert.assert_not_called()
        listed_networks = {entry[0] for entry in data}
        reputation_parse_count = sum(
            call.args[0] in listed_networks for call in parse.call_args_list
        )
        self.assertLessEqual(reputation_parse_count, len(data))


if __name__ == "__main__":
    unittest.main()
