import ipaddress
import json
import logging
import os
import socket
import sqlite3
import struct
import sys
import threading
import time
from datetime import datetime
from itertools import islice
from queue import Empty, Full, Queue

from src.const import CONST_LINK_LOCAL_RANGE
from src.database.configuration import (
    get_config_settings,
    get_local_network_cidrs,
    update_flow_metrics,
)
from src.database.ignorelist import get_ignorelist
from src.database.localhosts import update_localhost_stats
from src.database.newflows import update_new_flows
from src.database.senderstats import get_sender_stats_hour, update_sender_stats
from src.database.synthetics import identify_probes
from src.utils.locallogging import log_error, log_info, log_warn
from src.utils.network import get_broadcast_addresses
from src.utils.tags import apply_tags

DEFAULT_COLLECTOR_BACKLOG_MAX = int(os.getenv("COLLECTOR_BACKLOG_MAX", "10000"))
DEFAULT_COLLECTOR_BATCH_SIZE = int(os.getenv("COLLECTOR_BATCH_SIZE", "1000"))
collector_drop_metrics = {}
collector_dropped_packets = collector_drop_metrics


class CollectorDropReporter:
    def __init__(self, name):
        self.name = name
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self.stopped = threading.Event()
        self.pending = {"queue": 0, "socket": 0}
        self.thread = threading.Thread(target=self._report, daemon=True)

    def start(self):
        self.thread.start()

    def record(self, kind, count):
        with self.lock:
            self.pending[kind] += count
            if kind == "queue":
                collector_drop_metrics[self.name] = (
                    collector_drop_metrics.get(self.name, 0) + count
                )
            self.ready.set()

    def close(self):
        self.stopped.set()
        self.ready.set()
        self.thread.join(timeout=2)

    def _report(self):
        logger = logging.getLogger(__name__)
        last_report = None
        while True:
            self.ready.wait()
            if last_report is not None and not self.stopped.is_set():
                self.stopped.wait(max(0, 60 - (time.monotonic() - last_report)))
            with self.lock:
                counts = self.pending
                self.pending = {"queue": 0, "socket": 0}
                self.ready.clear()
                done = self.stopped.is_set()
            if counts["queue"]:
                log_error(
                    logger,
                    f"[ERROR] {self.name} collector backlog full; dropped "
                    f"{counts['queue']} incoming datagram(s)",
                )
            if counts["socket"]:
                log_error(
                    logger,
                    f"[ERROR] {self.name} socket receive buffer overflow; dropped "
                    f"{counts['socket']} incoming datagram(s)",
                )
            if counts["queue"] or counts["socket"]:
                last_report = time.monotonic()
            if done:
                return


def _enable_socket_drop_monitoring(listener, name):
    logger = logging.getLogger(__name__)
    if not sys.platform.startswith("linux"):
        log_warn(logger, f"[WARN] {name} socket drop monitoring is unavailable")
        return False
    if not hasattr(listener, "recvmsg"):
        log_error(
            logger, f"[ERROR] Cannot monitor {name} socket drops: recvmsg unavailable"
        )
        return False
    # SO_RXQ_OVFL is Linux socket option 40; Python may not expose its name.
    option = getattr(socket, "SO_RXQ_OVFL", 40)
    try:
        listener.setsockopt(socket.SOL_SOCKET, option, 1)
    except OSError as exc:
        log_error(logger, f"[ERROR] Cannot monitor {name} socket drops: {exc}")
        return False
    return True


def get_collector_drop_metrics(name=None):
    if name is not None:
        return int(collector_drop_metrics.get(name, 0))
    return dict(collector_drop_metrics)


def _positive_int(value, default):
    try:
        parsed = int(value)
        return parsed if parsed > 0 else default
    except (TypeError, ValueError):
        return default


def get_collector_limits(config_dict):
    backlog_limit = DEFAULT_COLLECTOR_BACKLOG_MAX
    for key in (
        "CollectorBacklogMax",
        "CollectorQueueMax",
        "CollectorBacklogLimit",
        "FlowCollectorBacklogMax",
        "FlowCollectorMaxQueue",
        "FlowCollectorMaxBacklog",
    ):
        if config_dict.get(key) is not None:
            backlog_limit = _positive_int(
                config_dict.get(key),
                DEFAULT_COLLECTOR_BACKLOG_MAX,
            )
            break
    batch_size = DEFAULT_COLLECTOR_BATCH_SIZE
    for key in (
        "CollectorBatchSize",
        "CollectorBatchMax",
        "CollectorBatchLimit",
        "FlowCollectorBatchSize",
        "FlowCollectorMaxBatch",
    ):
        if config_dict.get(key) is not None:
            batch_size = _positive_int(
                config_dict.get(key),
                DEFAULT_COLLECTOR_BATCH_SIZE,
            )
            break
    batch_size = min(batch_size, backlog_limit)
    return backlog_limit, batch_size


def collect_flow_packets(listener, packet_queue, stop_event, name, receiver_failed):
    logger = logging.getLogger(__name__)
    monitor_socket_drops = _enable_socket_drop_monitoring(listener, name)
    reporter = CollectorDropReporter(name)
    reporter.start()
    socket_drops = 0
    try:
        while not stop_event.is_set():
            try:
                if monitor_socket_drops:
                    data, ancillary, _, addr = listener.recvmsg(
                        65535, socket.CMSG_SPACE(4)
                    )
                    for level, kind, value in ancillary:
                        if (
                            level == socket.SOL_SOCKET
                            and kind == getattr(socket, "SO_RXQ_OVFL", 40)
                            and len(value) >= 4
                        ):
                            current = struct.unpack("=I", value[:4])[0]
                            delta = (current - socket_drops) % (1 << 32)
                            socket_drops = current
                            if delta:
                                reporter.record("socket", delta)
                else:
                    data, addr = listener.recvfrom(65535)
                try:
                    packet_queue.put_nowait((data, addr, time.time()))
                except Full:
                    reporter.record("queue", 1)
            except socket.timeout:
                continue
            except OSError as exc:
                if not stop_event.is_set():
                    log_error(logger, f"[ERROR] {name} socket error: {exc}")
                    receiver_failed.set()
                    stop_event.set()
                return
    finally:
        reporter.close()


def process_flow_batch(packets, parse_packet, name, source, config_dict, ignorelist):
    logger = logging.getLogger(__name__)
    tag_entries = json.loads(config_dict.get("TagEntries", "[]"))
    local_networks = [
        ipaddress.ip_network(cidr) for cidr in get_local_network_cidrs(config_dict)
    ]
    broadcast_addresses = get_broadcast_addresses(local_networks)
    if any(network.version == 4 for network in local_networks):
        broadcast_addresses.add("0.0.0.0")

    records = []
    ignorelist_activity = {}
    ip_stats = {}
    total_packets = total_bytes = 0
    datagram_count = 0
    sender_stats = {}
    decoded_packets = []
    exporter_records = {}
    for packet in packets:
        datagram_count += 1
        received_at = packet[2] if len(packet) > 2 else time.time()
        hour = get_sender_stats_hour(received_at)
        sender_ip = str(ipaddress.ip_address(packet[1][0]))
        try:
            decoded = parse_packet(*packet)
        except (ValueError, struct.error) as exc:
            counts = sender_stats.setdefault(
                (sender_ip, hour),
                {"packet_count": 0, "flow_count": 0, "error_count": 0},
            )
            counts["error_count"] += 1
            log_warn(logger, f"[WARN] Invalid {name} packet from {packet[1]}: {exc}")
            continue
        exporter = tuple(packet[1][:2])
        decoded_packets.append((received_at, hour, sender_ip, exporter, decoded))
        if decoded:
            exporter_records.setdefault(exporter, []).extend(decoded)

    exporter_probes = {
        exporter: iter(identify_probes(source, exporter, decoded))
        for exporter, decoded in exporter_records.items()
    }
    for received_at, hour, sender_ip, exporter, decoded in decoded_packets:
        real_count = 0
        synthetic_count = 0
        probes = islice(exporter_probes[exporter], len(decoded)) if decoded else ()
        observed_at = datetime.fromtimestamp(received_at).strftime("%Y-%m-%d %H:%M:%S")
        for record, probe in zip(decoded, probes):
            matched_ignorelist_ids = set()
            record = apply_tags(
                record.copy(),
                ignorelist,
                broadcast_addresses,
                tag_entries,
                config_dict,
                CONST_LINK_LOCAL_RANGE,
                matched_ignorelist_ids=matched_ignorelist_ids,
            )
            if probe is not None:
                synthetic_count += 1
                if not probe[2]:
                    record["_synthetic_probe"] = probe
                    records.append(record)
                continue
            real_count += 1
            for identifier in matched_ignorelist_ids:
                first, last, seen, packets_seen, bytes_seen = ignorelist_activity.get(
                    identifier, (observed_at, observed_at, 0, 0, 0)
                )
                ignorelist_activity[identifier] = (
                    min(first, observed_at),
                    max(last, observed_at),
                    seen + 1,
                    packets_seen + record["packets"],
                    bytes_seen + record["bytes"],
                )
            records.append(record)
            total_packets += record["packets"]
            total_bytes += record["bytes"]
            for direction in ("src", "dst"):
                stats = ip_stats.setdefault(
                    record[f"{direction}_ip"],
                    {
                        "src_packets": 0,
                        "dst_packets": 0,
                        "src_bytes": 0,
                        "dst_bytes": 0,
                    },
                )
                stats[f"{direction}_packets"] += record["packets"]
                stats[f"{direction}_bytes"] += record["bytes"]
        if not synthetic_count or real_count:
            counts = sender_stats.setdefault(
                (sender_ip, hour),
                {"packet_count": 0, "flow_count": 0, "error_count": 0},
            )
            counts["packet_count"] += 1
            counts["flow_count"] += real_count

    update_new_flows(records, ignorelist_activity=ignorelist_activity)
    try:
        update_sender_stats(sender_stats, source)
    except (
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RuntimeError,
        ArithmeticError,
    ) as exc:
        log_error(logger, f"[ERROR] Failed to update {name} sender statistics: {exc}")
    # Once flows are committed, ancillary failures must not replay their counters.
    try:
        real_flow_count = sum("_synthetic_probe" not in record for record in records)
        if not update_flow_metrics(
            total_packets, real_flow_count, total_bytes, source=source
        ):
            log_error(logger, f"[ERROR] Failed to update {name} metrics")
        for ip, stats in ip_stats.items():
            address = ipaddress.ip_address(ip)
            if any(address in network for network in local_networks):
                update_localhost_stats(
                    ip,
                    stats["src_packets"],
                    stats["dst_packets"],
                    stats["src_bytes"],
                    stats["dst_bytes"],
                )
        if int(config_dict.get("WriteNewFlowsToCsv", 0)) == 1:
            filename = (
                "/database/ipfix_newflows.csv"
                if source == "ipfix"
                else "/database/newflows.csv"
            )
            for record in records:
                if "_synthetic_probe" not in record:
                    write_new_flow_to_csv(record, filename)
        if datagram_count:
            log_info(
                logger,
                f"[INFO] Processed {len(records)} {name} flows from {datagram_count} packets",
            )
    except (
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RuntimeError,
        ArithmeticError,
    ) as exc:
        log_error(logger, f"[ERROR] {name} post-persistence updates failed: {exc}")


def drain_flow_packets(packet_queue, max_packets=None):
    packet_count = packet_queue.qsize()
    if max_packets is not None:
        packet_count = min(packet_count, max_packets)
    for _ in range(packet_count):
        try:
            yield packet_queue.get_nowait()
        except Empty:
            return


def wait_for_flow_batch(packet_queue, stop_event, interval, batch_size):
    deadline = time.monotonic() + interval
    threshold = min(batch_size, packet_queue.maxsize)
    while packet_queue.qsize() < threshold:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or stop_event.wait(min(remaining, 0.1)):
            return


def process_flow_packets(packet_queue, parse_packet, name, source, stop_event):
    logger = logging.getLogger(__name__)
    pending_packets = None
    decoded_packets = {}
    while not stop_event.is_set():
        try:
            config_dict = get_config_settings()
            if not config_dict:
                log_error(logger, f"[ERROR] Failed to load configuration for {name}")
                stop_event.wait(60)
                continue
            interval = int(config_dict.get("CollectorProcessingInterval", 60))
            if interval <= 0:
                raise ValueError("CollectorProcessingInterval must be positive")
            backlog_limit, batch_size = get_collector_limits(config_dict)
            packet_queue.maxsize = max(
                1,
                backlog_limit - batch_size,
            )
            ignorelist = get_ignorelist()
            if ignorelist is None:
                raise sqlite3.OperationalError("Ignorelist is unavailable")
            if pending_packets is None:
                pending_packets = list(
                    drain_flow_packets(packet_queue, max_packets=batch_size)
                )
            packet_indices = iter(range(len(pending_packets)))

            def pending_parser(*packet):
                # Retain each packet's decoding even if IPFIX templates later change.
                index = next(packet_indices)
                if index not in decoded_packets:
                    decoded_packets[index] = parse_packet(*packet)
                return decoded_packets[index]

            process_flow_batch(
                pending_packets, pending_parser, name, source, config_dict, ignorelist
            )
            pending_packets = None
            decoded_packets.clear()
            queued_count = packet_queue.qsize()
            if queued_count < min(batch_size, packet_queue.maxsize):
                wait_for_flow_batch(
                    packet_queue,
                    stop_event,
                    min(interval, 0.1) if queued_count else interval,
                    batch_size,
                )
        except (
            sqlite3.Error,
            ValueError,
            TypeError,
            KeyError,
            OSError,
            RuntimeError,
            ArithmeticError,
        ) as exc:
            log_error(logger, f"[ERROR] Failed to process {name} packets: {exc}")
            stop_event.wait(60)


def run_flow_collector(
    listen_address,
    listen_port,
    parse_packet,
    name,
    source,
    packet_queue=None,
    stop_event=None,
):
    logger = logging.getLogger(__name__)
    packet_queue = packet_queue if packet_queue is not None else Queue()
    stop_event = stop_event if stop_event is not None else threading.Event()
    receiver_failed = threading.Event()
    family = socket.AF_INET6 if ":" in listen_address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as listener:
        try:
            listener.bind((listen_address, int(listen_port)))
        except (OSError, ValueError, OverflowError) as exc:
            log_error(logger, f"[ERROR] Cannot bind {name} listener: {exc}")
            raise
        listener.settimeout(1)
        log_info(
            logger,
            f"[INFO] {name} collector listening on {listen_address}:{listen_port}",
        )
        receiver = threading.Thread(
            target=collect_flow_packets,
            args=(listener, packet_queue, stop_event, name, receiver_failed),
            daemon=True,
        )
        receiver.start()
        try:
            process_flow_packets(packet_queue, parse_packet, name, source, stop_event)
            if receiver_failed.is_set():
                raise OSError(f"{name} receiver failed")
        finally:
            stop_event.set()
            receiver.join(timeout=2)


def write_new_flow_to_csv(record, filename="/database/newflows.csv"):
    fieldnames = [
        "local_timestamp",
        "src_ip",
        "dst_ip",
        "nexthop",
        "input_iface",
        "output_iface",
        "packets",
        "bytes",
        "start_time",
        "end_time",
        "src_port",
        "dst_port",
        "tcp_flags",
        "protocol",
        "tos",
        "src_as",
        "dst_as",
        "src_mask",
        "dst_mask",
        "tags",
        "last_seen",
        "times_seen",
    ]
    try:
        line = (
            ",".join(
                [datetime.now().isoformat()]
                + [str(record.get(key, "")) for key in fieldnames[1:]]
            )
            + "\n"
        )
        if not os.path.isfile(filename) or os.path.getsize(filename) == 0:
            with open(filename, "a") as handle:
                handle.write(",".join(fieldnames) + "\n")
        with open(filename, "a") as handle:
            handle.write(line)
    except OSError as exc:
        log_error(
            logging.getLogger(__name__), f"[ERROR] Failed to write flow to CSV: {exc}"
        )
