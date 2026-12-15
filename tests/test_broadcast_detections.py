import json
import unittest
from unittest.mock import patch

from src.processes.discovery import do_discovery
from src.utils.detections import run_detectors


class BroadcastDetectionTests(unittest.TestCase):
    def setUp(self):
        for target in (
            "src.detect.update_localhosts.log_info",
            "src.detect.update_localhosts.log_error",
            "src.detect.detect_rogue_dhcp.log_info",
            "src.detect.detect_rogue_dhcp.log_warn",
            "src.processes.discovery.log_info",
            "src.processes.discovery.log_error",
        ):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def flow(
        src_ip="192.0.2.66",
        dst_ip="255.255.255.255",
        tags="Broadcast;",
        src_port=67,
        dst_port=68,
        protocol=17,
    ):
        return [
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            1,
            300,
            None,
            None,
            None,
            1,
            tags,
        ]

    def test_new_hosts_skip_broadcast_endpoints_but_keep_the_real_peer(self):
        for cidr, real_host, broadcast in (
            ("192.0.2.0/24", "192.0.2.10", "192.0.2.255"),
            ("198.51.100.0/25", "198.51.100.10", "198.51.100.127"),
        ):
            for reverse in (False, True):
                row = self.flow(
                    *(broadcast, real_host) if reverse else (real_host, broadcast)
                )
                for remove_broadcast in (0, 1):
                    config = {
                        "LocalNetworks": json.dumps([{"cidr": cidr}]),
                        "NewHostsDetection": 1,
                        "RemoveBroadcastFlows": remove_broadcast,
                    }
                    with (
                        self.subTest(
                            cidr=cidr,
                            reverse=reverse,
                            remove_broadcast=remove_broadcast,
                        ),
                        patch(
                            "src.detect.update_localhosts.get_localhosts",
                            return_value=set(),
                        ),
                        patch(
                            "src.detect.update_localhosts.insert_localhost_basic"
                        ) as insert_host,
                        patch("src.detect.update_localhosts.insert_action") as action,
                        patch("src.detect.update_localhosts.handle_alert") as alert,
                    ):
                        run_detectors([row], config)
                        insert_host.assert_called_once_with(real_host, json.dumps(row))
                        action.assert_called_once()
                        alert.assert_called_once()
                        self.assertEqual(alert.call_args.args[3], real_host)

    def test_new_hosts_preserve_point_to_point_host_routes_and_ipv6(self):
        for cidr, source, destination, expected in (
            (
                "192.0.2.0/31",
                "192.0.2.0",
                "192.0.2.1",
                ["192.0.2.0", "192.0.2.1"],
            ),
            (
                "198.51.100.10/32",
                "198.51.100.10",
                "203.0.113.10",
                ["198.51.100.10"],
            ),
            (
                "2001:db8::/64",
                "2001:db8::10",
                "2001:db8::ffff:ffff:ffff:ffff",
                ["2001:db8::10", "2001:db8::ffff:ffff:ffff:ffff"],
            ),
        ):
            config = {
                "LocalNetworks": json.dumps([{"cidr": cidr}]),
                "NewHostsDetection": 1,
                "RemoveBroadcastFlows": 1,
            }
            with (
                self.subTest(cidr=cidr),
                patch(
                    "src.detect.update_localhosts.get_localhosts", return_value=set()
                ),
                patch(
                    "src.detect.update_localhosts.insert_localhost_basic"
                ) as insert_host,
                patch("src.detect.update_localhosts.insert_action") as action,
                patch("src.detect.update_localhosts.handle_alert") as alert,
            ):
                run_detectors([self.flow(source, destination)], config)
                self.assertEqual(
                    [call.args[0] for call in insert_host.call_args_list], expected
                )
                self.assertEqual(action.call_count, len(expected))
                self.assertEqual(
                    [call.args[3] for call in alert.call_args_list], expected
                )

    def test_discovery_skips_existing_broadcast_records(self):
        eligible = {
            "192.0.2.10",
            "198.51.100.0",
            "198.51.100.1",
            "203.0.113.10",
            "2001:db8::ffff:ffff:ffff:ffff",
        }
        config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.0.2.0/24"},
                    {"cidr": "198.51.100.0/31"},
                    {"cidr": "203.0.113.10/32"},
                    {"cidr": "2001:db8::/64"},
                ]
            ),
            "EnableLocalDiscoveryProcess": 1,
            "ApprovedLocalDnsServersList": "192.0.2.1",
            "DiscoveryReverseDns": 1,
            "DiscoveryPiholeDhcp": 1,
            "DiscoveryNmapOsFingerprint": 1,
        }
        with (
            patch(
                "src.processes.discovery.get_config_settings", return_value=config
            ),
            patch(
                "src.processes.discovery.get_localhosts",
                return_value=eligible | {"192.0.2.255", "255.255.255.255"},
            ),
            patch("src.processes.discovery.calculate_update_threat_scores"),
            patch(
                "src.processes.discovery.dns_lookup",
                return_value=[{"ip": "192.0.2.10", "dns_hostname": "device.test"}],
            ) as dns,
            patch(
                "src.processes.discovery.get_pihole_network_devices", return_value=[]
            ) as devices,
            patch(
                "src.processes.discovery.get_pihole_dhcp_leases", return_value=[]
            ) as leases,
            patch(
                "src.processes.discovery.os_fingerprint", return_value=[]
            ) as fingerprint,
            patch("src.processes.discovery.update_localhosts") as update_host,
        ):
            do_discovery()
            for lookup in (dns, devices, leases, fingerprint):
                lookup.assert_called_once()
                self.assertEqual(lookup.call_args.args[0], eligible)
            update_host.assert_called_once()
            self.assertEqual(update_host.call_args.args[0], "192.0.2.10")

    def test_rogue_dhcp_broadcast_exception_respects_approval_and_filters(self):
        cases = (
            ("unauthorized", {}, True),
            ("router", {"src_ip": "192.0.2.1"}, False),
            ("approved", {"src_ip": "192.0.2.2"}, False),
            ("ignored", {"tags": "Broadcast;IgnoreList;"}, False),
            ("unicast", {"dst_ip": "192.0.2.10", "tags": ""}, True),
            ("directed broadcast", {"dst_ip": "192.0.2.255"}, True),
            ("request", {"src_port": 68, "dst_port": 67}, False),
            ("TCP", {"protocol": 6}, False),
            ("multicast excluded", {"tags": "Broadcast;Multicast;"}, False),
            ("link-local excluded", {"tags": "Broadcast;LinkLocal;"}, False),
        )
        for enabled in (0, "1"):
            config = {
                "LocalNetworks": '[{"cidr": "192.0.2.0/24", "router": "192.0.2.1"}]',
                "ApprovedDhcpServersList": "192.0.2.2",
                "RogueDhcpDetection": enabled,
                "RemoveBroadcastFlows": 1,
                "RemoveMulticastFlows": 1,
                "RemoveLinkLocalFlows": 1,
            }
            for name, changes, should_alert in cases:
                row = self.flow(**changes)
                with self.subTest(enabled=enabled, case=name), patch(
                    "src.detect.detect_rogue_dhcp.handle_alert"
                ) as alert:
                    run_detectors([row], config)
                    if enabled and should_alert:
                        alert.assert_called_once()
                        self.assertIs(alert.call_args.args[4], row)
                        self.assertEqual(alert.call_args.args[3], row[0])
                    else:
                        alert.assert_not_called()

    def test_broadcast_exception_does_not_change_other_detectors_or_duplicate_alerts(
        self,
    ):
        broadcast = self.flow()
        unicast = self.flow(dst_ip="192.0.2.10", tags="")
        rows = [broadcast, unicast]
        for remove_broadcast in (0, "1"):
            config = {
                "LocalNetworks": '[{"cidr": "192.0.2.0/24", "router": "192.0.2.1"}]',
                "RogueDhcpDetection": 1,
                "HighRiskPortDetection": 1,
                "RemoveBroadcastFlows": remove_broadcast,
            }
            with (
                self.subTest(remove_broadcast=remove_broadcast),
                patch("src.detect.detect_rogue_dhcp.handle_alert") as alert,
                patch("src.utils.detections.detect_high_risk_ports") as high_risk,
            ):
                run_detectors(rows, config)
                self.assertEqual(
                    [call.args[4] for call in alert.call_args_list], rows
                )
                high_risk.assert_called_once_with(
                    [unicast] if remove_broadcast else rows, config
                )


if __name__ == "__main__":
    unittest.main()
