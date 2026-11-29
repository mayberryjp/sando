import ipaddress
import os
import socket
import struct
import time
import uuid

from src.const import (
    CONST_COLLECTOR_LISTEN_ADDRESS,
    CONST_COLLECTOR_LISTEN_PORT,
    CONST_IPFIX_LISTEN_ADDRESS,
    CONST_IPFIX_LISTEN_PORT,
)
from src.database.configuration import get_local_network_cidrs
from src.database.synthetics import send_registered_probe


def make_probe(config_dict):
    probe_id = uuid.uuid4().hex
    value = int(probe_id, 16)
    networks = [
        ipaddress.ip_network(cidr)
        for cidr in get_local_network_cidrs(config_dict)
        if ipaddress.ip_network(cidr).version == 4
    ]
    network = networks[0] if networks else ipaddress.ip_network("198.18.0.0/15")
    if network.num_addresses > 2:
        src = network.network_address + 1 + value % (network.num_addresses - 2)
    else:
        src = network.network_address
    record = {
        "src_ip": str(src),
        "dst_ip": str(ipaddress.ip_address("198.18.0.0") + ((value >> 32) & 0x1FFFF)),
        "src_port": 1024 + ((value >> 64) % 64512),
        "dst_port": 1 + ((value >> 80) % 65535),
        "protocol": 6 if value & 1 else 17,
        "packets": 1 + ((value >> 96) % 10),
        "bytes": 64 + ((value >> 100) % 1400),
    }
    return probe_id, record


def encode_probe(collector, record, now=None):
    now = int(time.time()) if now is None else int(now)
    if collector == "netflow":
        header = struct.pack("!HHIIIIBBH", 5, 1, 1000, now, 0, 0, 0, 0, 0)
        flow = struct.pack(
            "!IIIHHIIIIHHBBBBHHBBH",
            int(ipaddress.ip_address(record["src_ip"])),
            int(ipaddress.ip_address(record["dst_ip"])),
            0,
            0,
            0,
            record["packets"],
            record["bytes"],
            1000,
            1000,
            record["src_port"],
            record["dst_port"],
            0,
            2,
            record["protocol"],
            0,
            0,
            0,
            0,
            0,
            0,
        )
        return header + flow
    if collector != "ipfix":
        raise ValueError("Unknown synthetic collector")
    fields = ((8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4))
    template = struct.pack("!HH", 256, len(fields)) + b"".join(
        struct.pack("!HH", *field) for field in fields
    )
    data = struct.pack(
        "!4s4sHHBII",
        socket.inet_aton(record["src_ip"]),
        socket.inet_aton(record["dst_ip"]),
        record["src_port"],
        record["dst_port"],
        record["protocol"],
        record["packets"],
        record["bytes"],
    )
    data += b"\0" * (-len(data) % 4)
    sets = struct.pack("!HH", 2, 4 + len(template)) + template
    sets += struct.pack("!HH", 256, 4 + len(data)) + data
    return struct.pack("!HHIII", 10, 16 + len(sets), now, 0, 0x53414E44) + sets


def collector_target(collector):
    if collector == "netflow":
        address = os.getenv("COLLECTOR_LISTEN_ADDRESS", CONST_COLLECTOR_LISTEN_ADDRESS)
        port = int(os.getenv("COLLECTOR_LISTEN_PORT", CONST_COLLECTOR_LISTEN_PORT))
    elif collector == "ipfix":
        address = os.getenv("IPFIX_LISTEN_ADDRESS", CONST_IPFIX_LISTEN_ADDRESS)
        port = int(os.getenv("IPFIX_LISTEN_PORT", CONST_IPFIX_LISTEN_PORT))
    else:
        raise ValueError("Unknown synthetic collector")
    address = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(address, address)
    return address, port


def send_probe(collector, config_dict):
    target = collector_target(collector)
    family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect(target)
        probe_id, record = make_probe(config_dict)
        packet = encode_probe(collector, record)
        send_registered_probe(sock, target, collector, probe_id, record, packet)
        return probe_id
