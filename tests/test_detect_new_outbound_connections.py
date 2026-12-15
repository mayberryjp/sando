import json
import unittest
from unittest.mock import patch

from src.detect.detect_new_outbound_connections import detect_new_outbound_connections
from src.utils.detections import run_detectors


class NewOutboundConnectionDetectionTests(unittest.TestCase):
    def setUp(self):
        for name in ("log_info", "log_error"):
            patcher = patch(f"src.detect.detect_new_outbound_connections.{name}")
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_port_comparisons_and_local_source_requirement(self):
        config = {
            "LocalNetworks": '[{"cidr": "192.168.1.0/24"}]',
            "NewOutboundDetection": 1,
        }
        cases = [
            ("192.168.1.10", 123, 123, True),
            ("192.168.1.10", 50000, 123, True),
            ("192.168.1.10", 123, 50000, False),
            ("203.0.113.10", 123, 123, False),
        ]
        for src_ip, src_port, dst_port, should_alert in cases:
            with self.subTest(src_ip=src_ip, src_port=src_port, dst_port=dst_port):
                row = [src_ip, "198.51.100.10", src_port, dst_port, 17]
                with patch(
                    "src.detect.detect_new_outbound_connections.handle_alert"
                ) as mock_handle_alert:
                    detect_new_outbound_connections([row], config)

                if should_alert:
                    mock_handle_alert.assert_called_once_with(
                        config,
                        "NewOutboundDetection",
                        "New outbound connection detected:\n"
                        f"Local client: {src_ip}\n"
                        f"Remote server: 198.51.100.10:{dst_port}\n"
                        "Protocol: 17",
                        src_ip,
                        row,
                        "New outbound connection detected",
                        "198.51.100.10",
                        dst_port,
                        f"{src_ip}_198.51.100.10_17_{dst_port}_NewOutboundDetection",
                    )
                else:
                    mock_handle_alert.assert_not_called()

    def test_only_nonlocal_destinations_are_outbound(self):
        config = {
            "LocalNetworks": json.dumps(
                [
                    {"cidr": "192.168.1.0/24"},
                    {"cidr": "192.168.2.0/24"},
                    {"cidr": "2001:db8:1::/64"},
                    {"cidr": "2001:db8:2::/64"},
                ]
            ),
            "NewOutboundDetection": 1,
            "LocalFlowsDetection": 1,
        }
        cases = [
            ("192.168.1.10", "192.168.1.20", False),
            ("192.168.1.10", "192.168.2.20", False),
            ("192.168.1.10", "198.51.100.20", True),
            ("2001:db8:1::10", "2001:db8:1::20", False),
            ("2001:db8:1::10", "2001:db8:2::20", False),
            ("2001:db8:1::10", "2001:db8:3::20", True),
        ]
        for src_ip, dst_ip, outbound in cases:
            row = [src_ip, dst_ip, 50000, 443, 6, 1, 100, None, None, None, 1, ""]
            with self.subTest(src_ip=src_ip, dst_ip=dst_ip), patch(
                "src.detect.detect_new_outbound_connections.handle_alert"
            ) as outbound_alert, patch(
                "src.detect.local_flows_detection.handle_alert"
            ) as local_alert, patch(
                "src.detect.local_flows_detection.log_info"
            ):
                run_detectors([row], config)

                if outbound:
                    outbound_alert.assert_called_once()
                    local_alert.assert_not_called()
                else:
                    outbound_alert.assert_not_called()
                    local_alert.assert_called_once()


if __name__ == "__main__":
    unittest.main()
