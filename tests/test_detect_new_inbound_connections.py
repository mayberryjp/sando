import unittest
from unittest.mock import patch

from src.detect.detect_new_inbound_connections import detect_new_inbound_connections
from src.utils.detections import run_detectors
from src.utils.tags import tag_ignorelist


class NewInboundConnectionDetectionTests(unittest.TestCase):
    def test_local_destination_and_port_heuristic(self):
        config = {
            "LocalNetworks": '[{"cidr": "10.0.20.0/24"}]',
            "NewInboundDetection": 1,
        }
        cases = [
            ("10.3.20.13", "10.0.20.13", 36940, 5555, 6, True),
            ("10.3.20.13", "10.0.20.13", 5555, 5555, 6, True),
            ("10.3.20.13", "10.0.20.13", 50000, 53, 17, True),
            ("10.3.20.13", "10.0.20.13", 53, 50000, 17, False),
            ("10.0.20.14", "10.0.20.13", 36940, 5555, 6, False),
            ("10.3.20.13", "10.4.20.13", 36940, 5555, 6, False),
            ("10.0.20.13", "10.3.20.13", 36940, 5555, 6, False),
        ]
        for src, dst, sport, dport, protocol, should_alert in cases:
            row = [src, dst, sport, dport, protocol]
            with self.subTest(row=row), patch(
                "src.detect.detect_new_inbound_connections.handle_alert"
            ) as alert:
                detect_new_inbound_connections([row], config)
                if should_alert:
                    alert.assert_called_once_with(
                        config,
                        "NewInboundDetection",
                        "New inbound connection detected:\n"
                        f"Remote client: {src}\n"
                        f"Local server: {dst}:{dport}\n"
                        f"Protocol: {protocol}",
                        dst,
                        row,
                        "New inbound connection detected",
                        src,
                        dport,
                        f"{src}_{dst}_{protocol}_{dport}_NewInboundDetection",
                    )
                else:
                    alert.assert_not_called()

    def test_pipeline_respects_enablement_ignorelist_and_broadcast_filter(self):
        rule = ("inbound-service", "*", "10.0.20.13", 5555, 6)
        allowed = dict(
            src_ip="10.3.20.13",
            dst_ip="10.0.20.13",
            src_port=36940,
            dst_port=5555,
            protocol=6,
        )
        rows = [
            [
                "10.3.20.13",
                "10.0.20.13",
                36940,
                5555,
                6,
                1,
                60,
                None,
                None,
                None,
                1,
                tag_ignorelist(allowed, [rule]),
            ],
            [
                "10.3.20.13",
                "10.0.20.14",
                36940,
                5555,
                6,
                1,
                60,
                None,
                None,
                None,
                1,
                "Broadcast;",
            ],
            [
                "10.3.20.13",
                "10.0.20.15",
                36940,
                5555,
                6,
                1,
                60,
                None,
                None,
                None,
                1,
                "",
            ],
        ]
        for level in (None, 0, "0", "1", 2):
            config = {
                "LocalNetworks": '[{"cidr": "10.0.20.0/24"}]',
                "RemoveBroadcastFlows": 1,
            }
            if level is not None:
                config["NewInboundDetection"] = level
            with self.subTest(level=level), patch(
                "src.detect.detect_new_inbound_connections.handle_alert"
            ) as alert:
                run_detectors(rows, config)
                if level in ("1", 2):
                    alert.assert_called_once()
                    self.assertEqual(alert.call_args.args[3], "10.0.20.15")
                    self.assertIs(alert.call_args.args[4], rows[2])
                else:
                    alert.assert_not_called()


if __name__ == "__main__":
    unittest.main()
