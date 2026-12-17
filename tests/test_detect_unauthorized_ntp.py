import json
import unittest
from unittest.mock import patch

from src.detect.detect_unauthorized_ntp import detect_unauthorized_ntp


class UnauthorizedNtpDetectionTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "LocalNetworks": json.dumps(
                [{"cidr": "192.0.2.0/24", "ntp_servers": ["192.0.2.1"]}]
            ),
            "BypassLocalNtpDetection": 1,
        }

    @staticmethod
    def flow(src_ip, dst_ip, src_port=123, dst_port=123, protocol=17):
        return [
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            1,
            90,
            None,
            None,
            None,
            1,
            "",
        ]

    def detect(self, rows):
        with patch(
            "src.detect.detect_unauthorized_ntp.handle_alert"
        ) as alert:
            detect_unauthorized_ntp(rows, self.config)
        return alert

    def test_approved_equal_port_request_and_reply_do_not_alert(self):
        request = self.flow("192.0.2.42", "192.0.2.1")
        reply = self.flow("192.0.2.1", "192.0.2.42")
        alert = self.detect([request, reply])
        alert.assert_not_called()

    def test_reply_only_batch_from_approved_server_does_not_alert(self):
        reply = self.flow("192.0.2.1", "192.0.2.42")
        alert = self.detect([reply])
        alert.assert_not_called()

    def test_unapproved_equal_port_request_still_alerts(self):
        request = self.flow("192.0.2.42", "203.0.113.9")
        alert = self.detect([request])
        alert.assert_called_once()
        self.assertIs(alert.call_args.args[4], request)
        self.assertEqual(
            alert.call_args.args[8], "192.0.2.42_203.0.113.9__UnauthorizedNTP"
        )

    def test_ephemeral_port_clients_keep_existing_behaviour(self):
        approved_request = self.flow("192.0.2.42", "192.0.2.1", 53000, 123)
        approved_reply = self.flow("192.0.2.1", "192.0.2.42", 123, 53000)
        unapproved_request = self.flow("192.0.2.42", "203.0.113.9", 53000, 123)
        alert = self.detect([approved_request, approved_reply, unapproved_request])
        alert.assert_called_once()
        self.assertIs(alert.call_args.args[4], unapproved_request)


if __name__ == "__main__":
    unittest.main()
