import socket
import unittest
from unittest.mock import Mock, patch

from src.processes.dhcpserver import (
    DHCP_ACK,
    DHCP_NAK,
    DHCP_OFFER,
    DHCP_OPTION_MESSAGE_TYPE,
    DHCP_OPTION_REQUESTED_IP,
    DHCP_OPTION_ROUTER,
    DHCP_OPTION_SERVER_ID,
    DHCP_OPTION_SUBNET_MASK,
    DHCPServer,
)


class DHCPRelayScopeTests(unittest.TestCase):
    def setUp(self):
        self.scopes = [
            {
                "cidr": "192.0.2.0/24",
                "subnet_mask": "255.255.255.0",
                "router": "192.0.2.1",
            },
            {
                "cidr": "198.51.100.0/24",
                "subnet_mask": "255.255.255.0",
                "router": "198.51.100.1",
            },
        ]
        self.server = DHCPServer("198.51.100.2", {}, scopes=self.scopes)
        self.server.sock = Mock()
        self.server.reload_scopes = Mock()
        self.server._record_event = Mock()
        self.server._get_registered_ip = Mock(return_value="192.0.2.10")

        for target, kwargs in (
            ("src.processes.dhcpserver.get_config_settings", {"return_value": {}}),
            ("src.processes.dhcpserver.update_localhost_last_dhcp_discover", {}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_packet(self, relay, options=None):
        return {
            "mac": "98:17:3c:a6:86:28",
            "options": options or {},
            "giaddr": relay,
            "ciaddr": "0.0.0.0",
            "htype": 1,
            "hlen": 6,
            "xid": 0x00ABCDEF,
            "flags": 0,
            "chaddr": bytes.fromhex("98173ca68628") + bytes(10),
        }

    def get_reply(self):
        data, destination = self.server.sock.sendto.call_args.args
        return self.server._parse_dhcp_packet(data), destination

    def test_discover_does_not_offer_reservation_outside_relay_scope(self):
        for relay in ("198.51.100.1", "203.0.113.1"):
            with self.subTest(relay=relay):
                self.server.sock.reset_mock()
                packet = self.make_packet(relay)

                self.server._handle_discover(packet, ("192.0.2.5", 68))

                self.server.sock.sendto.assert_not_called()

    def test_request_naks_reservation_outside_relay_scope(self):
        for server_identifier in (None, "198.51.100.2"):
            with self.subTest(server_identifier=server_identifier):
                self.server.sock.reset_mock()
                options = {
                    DHCP_OPTION_REQUESTED_IP: socket.inet_aton("192.0.2.10")
                }
                if server_identifier:
                    options[DHCP_OPTION_SERVER_ID] = socket.inet_aton(
                        server_identifier
                    )

                self.server._handle_request(
                    self.make_packet("198.51.100.1", options),
                    ("192.0.2.5", 68),
                )

                reply, destination = self.get_reply()
                self.assertEqual(
                    reply["options"][DHCP_OPTION_MESSAGE_TYPE], bytes([DHCP_NAK])
                )
                self.assertEqual(reply["yiaddr"], "0.0.0.0")
                self.assertNotIn(DHCP_OPTION_ROUTER, reply["options"])
                self.assertNotIn(DHCP_OPTION_SUBNET_MASK, reply["options"])
                self.assertEqual(destination, ("198.51.100.1", 67))

    def test_request_selected_for_another_server_is_ignored(self):
        options = {
            DHCP_OPTION_REQUESTED_IP: socket.inet_aton("192.0.2.10"),
            DHCP_OPTION_SERVER_ID: socket.inet_aton("203.0.113.2"),
        }

        self.server._handle_request(
            self.make_packet("198.51.100.1", options), ("192.0.2.5", 68)
        )

        self.server.sock.sendto.assert_not_called()
        self.server._get_registered_ip.assert_not_called()

    def test_same_subnet_relay_receives_offer_and_ack_with_scope_options(self):
        self.server._get_registered_ip.return_value = "198.51.100.10"
        relay = "198.51.100.1"

        self.server._handle_discover(self.make_packet(relay), ("192.0.2.5", 68))
        offer, destination = self.get_reply()
        self.assertEqual(
            offer["options"][DHCP_OPTION_MESSAGE_TYPE], bytes([DHCP_OFFER])
        )
        self.assertEqual(offer["yiaddr"], "198.51.100.10")
        self.assertEqual(
            socket.inet_ntoa(offer["options"][DHCP_OPTION_ROUTER]), relay
        )
        self.assertEqual(destination, (relay, 67))

        self.server.sock.reset_mock()
        request_options = {
            DHCP_OPTION_REQUESTED_IP: socket.inet_aton("198.51.100.10")
        }
        self.server._handle_request(
            self.make_packet(relay, request_options), ("192.0.2.5", 68)
        )
        ack, destination = self.get_reply()
        self.assertEqual(ack["options"][DHCP_OPTION_MESSAGE_TYPE], bytes([DHCP_ACK]))
        self.assertEqual(ack["yiaddr"], "198.51.100.10")
        self.assertEqual(socket.inet_ntoa(ack["options"][DHCP_OPTION_ROUTER]), relay)
        self.assertEqual(destination, (relay, 67))
