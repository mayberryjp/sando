<p align="center">
  <img src="assets/small.png?text=Sando" alt="Sando Logo" />
</p>

# Sando - Know your network

**Sando** is a lightweight, customizable, and powerful **network monitoring solution**. Sando helps you inventory the devices on your network, monitor, detect, and respond to suspicious activity in your network with ease.

It helps answer:

- What hosts are on my network?
- What internet destinations are they connecting to?
- What DNS lookups are they doing?
- Which flows, hosts, countries, ports, or services are they talking to?

Videos:

- [30 second intro](https://www.youtube.com/watch?v=6P8XtUhSUis)
- [What is Sando?](https://www.youtube.com/watch?v=2rwY5qXNQjk)

---

## 🌟 **Features**

### 🔍 **Network Host Inventorying**
- Integrated DHCP Server **won't respond to unknown hosts**.
- DHCP Relay support **supports multiple VLANs** from one DHCP Server.
- Maintains **network host inventory** and **easily classify hosts on your network**.

### 🔍 **Network Flow Monitoring**
- Detect **new hosts** joining your network.
- Monitor **local, router, and foreign flows**.
- Identify **new outbound connections** and **high-bandwidth flows**.
- Dead-connection results always show a host in `LocalNetworks` as the source,
  swapping IPs and ports when only the destination is local. After normalization,
  only source ports greater than destination ports qualify. Results group by
  source IP, destination IP, destination port, and protocol, ignoring source port.
  Any matched reverse packets exclude the entire group. Ignore-list tags do not
  exclude candidates; already-dead-tagged candidates are skipped. Local-to-local
  flows retain their direction; flows with no local endpoint are excluded.
  Counters retain the recorded traffic direction. The standard alert-flow payload
  uses `0` in its source-port slot because an aggregate has no single source port.
  Each historical query caches local-network membership for up to 65,536 IPs,
  avoiding repeated IP/CIDR parsing across flows. The cache is discarded after
  the query so local-network configuration changes apply on the next run.

### 🌍 **Geolocation and Reputation**
- Detect traffic to **banned countries**.
- Integrate with **reputation lists** to detect malicious IPs.
- Reputation detection indexes numeric IP ranges separately for IPv4 and IPv6.
  Binary searches include range boundaries and handle nested networks without
  scanning or reparsing the whole list for every flow. Local-source detection
  and `OtherNetworks` destination exclusions remain unchanged.
- Detect traffic bypassing **local DNS** or **NTP servers**.

### 📊 **Real-Time Alerts**
- Get instant alerts via **Telegram** for critical events.
- Log all detections in a centralized database for easy analysis.

### 🛠️ **Customizable Configurations**
- Fine-tune detection thresholds and approved lists.
- Enable or disable specific detection mechanisms.
- Integrate with **Pi-hole** and **AdGuard** for DNS query monitoring.

### 📊 **Integrations**
- Works with Home Assistant and Homepage.dev dashboard and potentially more
- Works with Pihole and PfSense, OPNSense
- Works with various reputation and geolist providers like MaxMind, IPASN, Tor list, etc
- Reputation, MaxMind geolocation, ASN/ISP, IANA services, and Tor node refreshes
  replace their stored snapshots atomically after validating the input. Removed
  upstream entries are removed locally, and country/site and ASN/ISP changes
  take effect on the next successful refresh. Failed downloads (without usable
  MaxMind cached CSVs), malformed/empty feeds, or database write failures retain
  the previous snapshot.
- MaxMind refreshes require both IPv4 and IPv6 blocks CSVs and the locations CSV;
  valid cached CSVs remain a fallback when downloading fails. Local, other-network,
  and multicast labels are applied after country data. Reputation exclusions
  apply to the replacement snapshot, including clearing it when every downloaded
  network is excluded. ASN download ETags advance only after a committed refresh.

### ⚡ **Lightweight and Efficient**
- Designed to run on minimal hardware.
- Perfect for Raspberry Pi, home servers, or virtual machines.

---

## 🎯 **Why Choose Sando?**

- **Simple Setup**: Easy to install and configure.
- **Customizable**: Tailor the system to your specific needs.
- **Open Source**: Fully transparent and community-driven.

---

## 🚀 **Get Started Today!**

Take control of your home network with **Sando**. Start monitoring, detecting, and protecting your network today!


---

## Recent Updates

Recent backend and dashboard updates include:

- Discord notifications: Sando can now send alerts through Discord webhooks in addition to Telegram. See [sando#11](https://github.com/mayberryjp/sando/issues/11) and [sando-website#1](https://github.com/mayberryjp/sando-website/issues/1).
- Safer configuration UI: sensitive settings are obscured by default in the dashboard and can be temporarily revealed with a show/hide control. This covers Telegram, Discord, Pi-hole, AdGuard, and MaxMind secrets. See [sando-website#5](https://github.com/mayberryjp/sando-website/issues/5).
- Firewall interface metadata: host/network data can store firewall interface names when that information is available. See [sando#32](https://github.com/mayberryjp/sando/issues/32).
- Performance database maintenance: `dbperformance` records older than 180 days are removed at backend startup. See [sando#31](https://github.com/mayberryjp/sando/issues/31).
- Troubleshooting note: if the Sando host/container itself is not appearing in traffic or alerts, make sure the server network is included in `LocalNetworks`. See [sando#7](https://github.com/mayberryjp/sando/issues/7).

---

## Architecture

Sando is split into two containers:

- `sando`: Python backend. Runs the NetFlow and IPFIX collectors, API, detections, integrations, discovery, watchdog, optional DHCP server, optional sinkhole DNS server, and MCP server.
- `sando-website`: Vue 3/Vite frontend. Serves the dashboard on port `3030` and calls the backend API.

Data flow:

```text
Firewall/router NetFlow v5 -> UDP/2055 -> sando collector
Firewall/router IPFIX v10 -> UDP/4739 -> sando ipfix
Both collectors -> shared tagging, flow/host statistics and SQLite databases
                -> detection processor -> API on TCP/8044
                                       -> dashboard on TCP/3030
```

The backend is managed with supervisord and starts multiple processes. Most detections and optional services are controlled by settings and can be enabled or disabled from the dashboard.

---

## Ports

| Service | Port | Required | Notes |
| --- | --- | --- | --- |
| Dashboard | TCP/3030 | Yes | Served by `sando-website` |
| Local API | TCP/8044 | Yes | Served by `sando` |
| NetFlow v5 collector | UDP/2055 | Yes | Configure your firewall/router to export here |
| IPFIX v10 collector | UDP/4739 | Yes, when exporting IPFIX | Runs alongside NetFlow; supports IPv4 and IPv6 flow records |
| Sinkhole DNS | TCP/UDP 53 | Optional | Only if `SinkHoleDns` is enabled |
| DHCP server | UDP/67 | Optional | Only if `DhcpServer` is enabled |
| MCP server | TCP/8030 | Optional/experimental | Local MCP endpoint |

Do not expose these ports directly to the internet.

### Management networks

`ManagementNetworks` excludes traffic from configured source networks from
`NewInboundDetection` only. Destination matches do not suppress alerts.
Outbound and other detections, flow storage, tagging, and statistics are
unchanged; this is not a global ignore-list rule.

Read the setting with `GET /api/configurations` and update it with
`POST /api/configurations`:

```json
{
  "key": "ManagementNetworks",
  "value": ["10.3.20.13/32", "10.4.20.0/24"]
}
```

The API accepts either an array of CIDR strings or a JSON-encoded array string.
It validates every entry and stores a JSON-encoded array string, consistent
with other configuration values. IPv4 and IPv6 are supported; host bits are
normalized (for example, `10.4.20.13/24` becomes `10.4.20.0/24`).
Malformed values return HTTP `400` without changing the setting; database
write failures return `500`.

The default is `"[]"` (no exclusions). Set `value` to `[]` to clear it.
Changes take effect on the next processor run without a restart.
`LocalNetworks` still determines which destinations qualify as local inbound
servers; adding a management network does not make it a local network.

### Alert history and pagination

`GET /api/alerts/recent` returns all stored alerts by default, allowing the
dashboard to paginate locally without a backend result cap. The response remains
a JSON array with the existing alert fields.

Clients can optionally request a slice with
`GET /api/alerts/recent?limit=50&offset=100`. `limit` is the maximum row count;
`offset` is the number of rows to skip (default `0`). Omitting `limit` returns
all remaining rows, and `limit=0` returns an empty array. Both parameters must be
non-negative integers; invalid values return HTTP `400`.

Results are ordered by `first_seen` descending, then `id` descending for stable
ordering when timestamps match. Offset-based pages may shift if alerts are
inserted or deleted between requests.

### Flow receiver log

`GET /api/senderstats` returns hourly receiver statistics from
`/database/senderstats.db`:

```json
{
  "stats": [{
    "sender_ip": "10.0.20.4",
    "collector": "ipfix",
    "timestamp": "2026-11-30T06:00:00+09:00",
    "packet_count": 12,
    "flow_count": 240,
    "error_count": 1
  }]
}
```

Each row is keyed by the UDP sender IP, collector (`netflow` for NetFlow v5 or
`ipfix` for IPFIX v10), and arrival hour, not the source addresses inside flow
records. Sender ports are combined. Timestamps mark hour boundaries in the
container's local timezone (configured via `TZ`, for example `Asia/Tokyo`) and
include the UTC offset. Results are newest first, then sorted by sender IP and
collector. Buckets retain their Unix timestamps internally, so repeated local
hours during daylight-saving changes remain distinct.
`packet_count` counts successfully parsed UDP datagrams; `flow_count` counts
decoded flow records, not the packets reported inside those flows.
Well-formed template-only, options, or unknown-template IPFIX messages count as
packets with zero decoded flows. Parser-rejected datagrams increment only
`error_count`.

Only hours with received datagrams are stored; inactive hours are not
zero-filled. The current hour and previous 99 hours are retained. Older rows
are purged on batch writes, API reads, and the watchdog's 60-second maintenance
loop. Counts are persisted at the collector processing interval, using each
datagram's original receipt time. The collector creates the database on startup
for new and existing installations.

Optional exact-match filters can be combined:
`GET /api/senderstats?sender_ip=10.0.20.4&collector=ipfix`.
Both IPv4 and IPv6 sender addresses are supported. Invalid IP addresses or
collector values return HTTP `400`; database failures return `500`.

### Structured DHCP history

`GET /api/dhcp/logs` returns structured DHCP server events in a JSON object:

```json
{
  "logs": [{
    "id": 42,
    "timestamp": "2026-11-23T10:03:27.123+09:00",
    "interface": "VLAN30",
    "event": "reply_sent",
    "dhcp_message": "ACK",
    "peer": "10.2.30.1:67",
    "transaction_id": "0e5c33f4",
    "client_mac": "98:17:3C:A6:86:28",
    "reason": null,
    "details": {}
  }],
  "total": 1,
  "limit": null,
  "offset": 0
}
```

History is persisted in `/database/dhcplogs.db` and retained for **seven days**.
Expired entries are removed when events are written or history is retrieved,
and by the watchdog's 60-second maintenance loop even when DHCP is idle or
disabled. The collector initializes this
database on startup for both new and existing installations.

Optional exact-match filters are `client_mac`, `event`, `transaction_id`, and
`interface`; combine them with `&`. MAC addresses and eight-digit hexadecimal
transaction IDs are case-insensitive. For example:

```text
GET /api/dhcp/logs?client_mac=98:17:3C:A6:86:28&event=reply_sent&limit=50&offset=0
```

Without `limit`, all retained matching events are returned. `limit` and `offset`
must be non-negative integers within SQLite's signed 64-bit range; `limit=0`
returns no rows. `total` counts matching events before pagination. Invalid
queries return HTTP `400`, and database failures return `500` rather than an
empty success response. Results are newest first, then descending `id` for
timestamp ties; offset pages may shift as new events arrive.

Events are `worker_started`, `worker_stopped`, `worker_failed`,
`request_received`, `reply_received`, `reply_sent`, `request_ignored`,
`packet_dropped`, `send_failed`, and `processing_error`. Reasons explain passive
monitoring, unknown clients, scope mismatches, NAKs, malformed packets, and
failures. DHCP names include Discover, Offer, Request, ACK, NAK, Release,
Decline, and Inform. `details` contains parsed packet fields (including relay,
client, and offered IPs), raw DHCP options keyed by option number with
hexadecimal values, decoded hostname/requested IP, and lease time in seconds.
Worker events instead include listen/server configuration.

Timestamps include the backend's local UTC offset; a frontend can render them
in Asia/Tokyo or another selected timezone. `interface` comes from the matching
`LocalNetworks` scope's `firewall_interface_name`, or is `null` when unknown.
Other unavailable fields are also `null`, not fabricated values. Sando is a
server receiving requests via relays, so it records replies **sent**, not
Modan-style forwarding hops it cannot observe. Logging does not change lease
decisions, and persistence failures are reported without preventing replies.
This endpoint supplies backend data only; a dashboard table is not included.

### Docker container hosts

Device classifications use the existing `icon` field. Set `icon` to
`DOCKER_CONTAINER` (`DOCKER CONTAINER` is also accepted and normalized).
`PUT /api/localhosts/<ip_address>` accepts an optional `docker_host`: the
`ip_address` of an existing local device classified as `LINUX_SERVER` or
`WINDOWS_SERVER`, not free-form text. For example:

```json
{
  "icon": "DOCKER_CONTAINER",
  "local_description": "Application container",
  "docker_host": "192.168.1.10"
}
```

Populate the optional Docker host dropdown from
`GET /api/localhosts/docker-hosts`. It returns an array of
`{"ip_address": "...", "local_description": "...", "icon": "LINUX_SERVER"}`
objects (including Windows servers), or `[]` if none are eligible.
Only show this dropdown for containers; use the IP as its submitted value
and the description/IP as its label.

Host list/detail responses include nullable `docker_host`. Omit it on update
to preserve a container's current reference, or send `null` to clear it.
Switching a container to another classification clears its reference.
Deleting a referenced server or changing it to a non-server classification
clears dependent containers' references; changing its IP updates them.
Invalid references, self-references, or a non-null `docker_host` on a
non-container return HTTP `400` without changing the classification.
Unknown devices return `404`; database failures return `500`.
Schema version 23 adds the nullable column to existing installations.

### Connected network metadata

`GET /api/localhosts` and `GET /api/localhosts/<ip_address>` include two
top-level fields derived from the host's `ip_address` and `LocalNetworks`:

```json
{
  "ip_address": "10.1.10.2",
  "connected_interface_name": "server_vlan",
  "connected_network": "10.1.10.2/24"
}
```

The matching network's `firewall_interface_name` is lowercased; its `cidr`
is returned exactly as configured. CIDRs containing host bits are accepted.
For overlapping networks, the longest prefix wins; the first configured
entry wins ties. An unmatched host receives `null` for both fields; a
matched network without an interface name still returns its CIDR.
IPv4 and IPv6 host addresses are supported. Values are derived on each
read, not saved to the host table. Invalid network configuration or lookup
failures return HTTP `500` rather than claiming the host is unmatched.

### Available IP lookup

`GET /api/localhosts/available-ip?network=192.168.1.0%2F24` returns:

```json
{"ip_address": "192.168.1.2"}
```

Supply an IPv4 subnet in CIDR notation using the `network` query parameter.
Host bits are normalized (for example, `192.168.1.42/24` searches
`192.168.1.0/24`). The lowest usable address not present in the host inventory
or configured as a router in `LocalNetworks` is returned. Offline and
unclassified hosts still count as occupied. Network and broadcast addresses
are excluded for ordinary subnets; `/31` and `/32` use standard IPv4 host
semantics (two hosts and one host, respectively).

This is an inventory-only suggestion: no probing, saving, or reservation occurs.
Devices Sando has never seen may still use the address. Repeated or concurrent
requests can return the same address until the frontend saves an assignment.
Responses are not cacheable. Missing/invalid CIDRs and IPv6 return HTTP `400`,
exhausted subnets return `404`, and lookup failures return `500`.

---

## Security

Sando is currently intended for trusted private networks. Not all production security controls are implemented yet, including user authentication, API keys, TLS between the dashboard and API, and database encryption.

Recommended security posture:

- Run Sando only on a private LAN or management VLAN.
- Do not expose `3030`, `8044`, `8030`, `2055`, `4739`, `53`, or `67` to the internet.
- Use firewall rules to limit dashboard and API access to admin devices.
- Back up the `/database` volume because it contains Sando's persistent state.
- Review opt-in cloud/API settings before enabling them.
- The dashboard masks sensitive configuration values by default, including Telegram, Discord, Pi-hole, AdGuard, and MaxMind secrets.

---

## Installation

See `docker_config_examples/` for backend examples and `sando-website/docker_example_configs/` in the website repository for dashboard examples.

### Backend collector/API container

```yaml
version: "3"
services:
  sando:
    network_mode: host
    container_name: sando
    restart: "unless-stopped"
    image: mayberry4477/sando:latest
    volumes:
      - /docker/sando:/database
    environment:
      - SITE=FARM
      - TZ=Asia/Tokyo
```

`SITE` is the site name shown in Sando. `/database` is the persistent volume for configuration and all SQLite databases.

Timestamps returned by the API and MCP use the backend's local time, without
conversion to UTC or the client's timezone. Set `TZ` to your local timezone
(for example, `Asia/Tokyo`) in the backend container. Action timestamps use
`YYYY-MM-DD HH:MM:SS` without a timezone suffix. Existing records are left
unchanged, so actions saved by older versions may still contain UTC times.

### Dashboard container

```yaml
version: "3"
services:
  sando-website:
    network_mode: host
    container_name: sando-website
    restart: "unless-stopped"
    image: mayberry4477/sando-website:latest
    volumes:
      - /docker/sando-website:/database
    environment:
      - TZ=Asia/Tokyo
      - SANDO_API_BASE_URL=http://192.168.1.10:8044
```

`SANDO_API_BASE_URL` must be a URL that your browser can reach from your desktop, laptop, or mobile device. Use the IP address or hostname of the machine running the `sando` backend container.

After both containers are running, open:

```text
http://YOUR_SANDO_HOST:3030
```

### Published images vs local builds

Use the `mayberry4477/sando:latest` and `mayberry4477/sando-website:latest` images if you want to pull published containers.

---

## Initial Configuration

After first startup, configure your router/firewall to export NetFlow v5 to UDP port `2055`, IPFIX v10 to UDP port `4739`, or both to the backend container.

Then open the Sando dashboard and configure:

- Local networks, for example `192.168.1.0/24`.
- Router IP addresses, if you want router-flow detection.
- Processes and detections you want enabled.
- Notification integrations, if desired.
- Optional discovery, Pi-hole, AdGuard, DHCP, sinkhole DNS, reputation, ASN, Tor, or MaxMind integrations.

New host detection is enabled by default in the install configuration and is a good first detection to use while building a local inventory. Other detections can be enabled after you have tuned local networks, approved services, and ignore lists.

If you use Sando's DHCP server, it can work with DHCP relay across multiple VLANs or within one network. All relevant subnets must be configured as local networks.

---

## Configure IPFIX v10

Configure your exporter to send IPFIX **version 10 over UDP** to the backend host on port `4739`. NetFlow v9 is not IPFIX and is not accepted. Both collectors are enabled by default and run as separate supervisord processes (`collector` and `ipfix`), monitored by the watchdog.

- The NetFlow collector owns database/configuration initialization. IPFIX waits at least 30 seconds and checks the initialization marker and required tables before listening; it does not reinitialize databases or clear queued flows. Bootstrap still runs when `StartCollector` is disabled.
- `StartCollector` and `StartIpfixCollector` independently enable their respective listeners. Disabled processes remain alive for watchdog monitoring and recheck settings every 30 seconds. Restart the corresponding supervisor process after disabling an already-running listener.
- Override bindings with `COLLECTOR_LISTEN_ADDRESS` / `COLLECTOR_LISTEN_PORT` and `IPFIX_LISTEN_ADDRESS` / `IPFIX_LISTEN_PORT`. Ports default to `2055` and `4739`; do not give both listeners the same binding. An IPv6 transport binding such as `IPFIX_LISTEN_ADDRESS=::` is supported; IPv6 flow records can also arrive over IPv4 UDP transport.
- With bridge networking, publish both `2055:2055/udp` and `4739:4739/udp`. The host-network deployment example requires no additional port mappings.

IPFIX templates are cached separately for each exporter IP/source port and observation domain. Exporters must send templates before data and refresh them more often than every 30 minutes, including after collector restarts. The cache holds up to 4,096 templates; missing/expired templates and malformed messages are logged rather than stopping other exports. UDP template withdrawals are ignored per RFC 7011.

Flow templates must include source/destination IPv4 (`8`/`12`) or IPv6 (`27`/`28`) addresses, `protocolIdentifier` (`4`), `packetDeltaCount` (`2`), and `octetDeltaCount` (`1`). Transport ports (`7`/`11`) are optional and default to zero when absent. Netcontrol's ICMP type/code encoding is retained as the numeric destination-port value. Reduced-size integers, multiple records/sets, variable-length fields, and enterprise fields are supported; unknown/enterprise fields and options metadata are skipped. Total-counter-only templates are logged and not ingested. Export unsampled, delta-counter flows (`sampling_rate: 1` for Netcontrol). Unexpected sampled exports produce a warning; packet/octet counts remain observed values and are never multiplied. Counters larger than SQLite's signed 64-bit range are rejected with a log message.

IPv4 and IPv6 flows follow the same tagging, transient-flow upsert, host statistics, detection, historical-flow, traffic statistics, and Explore/API workflow. IPFIX `flowStartMilliseconds` / `flowEndMilliseconds` (IEs `152`/`153`) populate the existing `flow_start` / `flow_end` columns as local-time strings with millisecond precision. `last_seen` records receiver arrival time separately, not delayed batch-processing time. Without exported timestamps, flow times use receipt time as NetFlow does. Repeated segments retain the earliest start, latest end, and latest receipt through transient and historical aggregation. Inverted exported times are warned about, not silently corrected; timestamps outside the supported datetime range are rejected.

IPFIX is intentionally normalized into the existing NetFlow columns without a separate record model or schema migration. This is compatible ingestion for unsampled Netcontrol exports, **not full compliance with its lossless receiver specification**: TOS and exporter/session provenance are not stored in the five-tuple aggregation key; sampling metadata and sequence numbers are not retained with flows; duplicates are not suppressed; missing context, ICMP/SCTP interpretation, counters and API number precision retain the legacy model's limitations. Use a trusted network and distinct monitored traffic to avoid ambiguous attribution or duplicate counting.

The IPFIX collector logs a warning for possible data-record sequence gaps per exporter endpoint and observation domain. Flow and options data records count toward the sequence; templates do not. UDP reordering or exporter restarts can also produce apparent gaps, and a warning cannot identify whether loss occurred on the network, at the socket, or in the collector queue. Sequence tracking starts with the first decodable message, resets when a template is missing, and is in-memory only; it cannot detect losses before the first or after the last observed message. After three consecutive backward-sequence messages, it warns and starts a new baseline to recover from a possible exporter restart; reordered messages can also trigger this. Warnings are local logs (and the daily log if enabled), not error actions or cloud reports.

Add IPv6 CIDRs to `LocalNetworks` with `"ip_version": 6`. IPv6 multicast and link-local tags are supported; country, ASN and reputation lookups keep IPv4 and IPv6 ranges separate. MaxMind imports both block CSVs and ASN imports the combined IPv4/IPv6 dataset; refresh these integrations after upgrading to obtain IPv6 enrichment.

IPv6 range integers are stored losslessly as fixed-width `v6:` hexadecimal text in SQLite and decoded by database helpers; existing IPv4 storage is unchanged. Explore's IPv4 numeric index columns are `NULL` for IPv6, while address text columns remain searchable and enrichment is retained.

Both collectors use `CollectorProcessingInterval`, `WriteNewFlowsToCsv`, and the same tags/detections. They drain queued batches continuously, briefly coalescing partial batches; while idle, they start early if a full batch accumulates, otherwise processing and idle metrics refresh at the configured interval. When CSV output is enabled, NetFlow writes `/database/newflows.csv` and IPFIX writes `/database/ipfix_newflows.csv` to avoid competing headers. Shared totals are updated transactionally; `LastPackets`, `LastFlows`, and `LastBytes` sum the latest completed batch from each collector, which can be shorter than the configured interval when traffic is heavy.

Both collectors report application queue drops as errors, including the number of dropped datagrams. On Linux they also report socket receive-buffer drops using `SO_RXQ_OVFL`; these are detected only when a subsequent datagram is received. Drop reports are aggregated and rate-limited to avoid overloading the receiver. Socket drop monitoring is unavailable on other platforms and a warning is logged; failure to enable it on Linux is logged as an error. Error actions and optional cloud reports follow the normal error-logging settings.

### Synthetic end-to-end flow health

The supervised, watchdog-monitored `synthetics` worker sends **10 real UDP
datagrams/minute to each enabled collector** (one every six seconds). Each
datagram contains one varying, unique IPv4 flow; every IPFIX datagram includes
its own template and data. `StartSynthetics=0` disables sends without stopping
the worker. Collector transport overrides above are respected; wildcard
bindings use loopback. No catch-up bursts are sent after worker stalls.

`GET /api/synthetics` returns 100 container-local hourly buckets **per protocol** from
`/database/synthetics.db`: `sent`, `processed`, `loss` (`sent - processed`, not a
timeout), `loss_pct` (`100 * loss / sent`, `null` when no probes were sent),
and min/avg/max send-to-completion latency in milliseconds (`null`
until a completion). The API's `hour` is a local-time string such as
`2026-11-30 07:00:00`, using the container timezone (`TZ` in Compose).
Bucket boundaries follow local hours, including fractional-hour timezones.
Unix timestamps remain internal database keys so repeated daylight-saving
hours stay separate, although their displayed local strings can match.
Completion is attributed to the original send hour,
including delayed processing, and duplicates cannot increase counts.
Latency uses persisted wall-clock nanoseconds; clock corrections can affect it
(negative deltas are clamped to zero). Sends are counted after successful UDP
send, not proof of UDP delivery. A crash between sending and confirming the
send can undercount that send; its durable preregistered identity still excludes
the packet from real traffic.

Identification requires the registered collector, exporter IP/source port and
exact five-tuple, never a blanket IP exclusion. Probe identities are looked up
once per exporter in each collector batch. Internal provenance survives
the transient queue in a separate table without changing detector row layout
or colliding with real aggregation. Probes traverse the same tagging, filtering
and enabled flow-detector runner in an isolated context. They do not generate
alerts/notifications, CSV, historical flows, host/sender/traffic statistics or
persisted detection state. Detector errors (including internally logged/swallowed
errors) leave probes unacknowledged and queued for retry; completing all enabled
flow stages is required for acknowledgement. Disabling detection processing
therefore leaves sends outstanding.

Collector batches snapshot the received queue so new arrivals do not indefinitely
delay persistence. Transient identification, tagging, or flow-write errors retain
the batch in memory for retry, including its decoded packets and original receipt
times. CSV and counter updates happen after flow persistence and cannot cause a
committed batch to be replayed. Unpersisted batches do not survive a collector
process restart, and malformed packets remain rejected rather than retried
individually.

Real-flow detector failures are logged without preventing synthetic processing.
Enabled geolocation and reputation snapshots are loaded and validated once per
processor cycle, shared by real flows and probes, and reloaded on the next cycle.
Invalid CIDRs, encoded IP numbers, or ranges inconsistent with their CIDR reject
the entire affected snapshot, with the table, network key, field and escaped
value in the diagnostic. No corrupt rows are silently skipped or automatically
repaired. A clean SQLite integrity check alone does not validate field contents.
Missing or corrupt reference data logs incomplete detection coverage and skips
only the dependent real-flow stages; unrelated stages continue. Synthetic probes
are deferred until all enabled reference snapshots are available, rather than
being acknowledged with incomplete coverage. Failed loads are cached for the
cycle instead of repeated for each probe.

Each cycle retrieves at most **100 pending probes** and spends at most **30 seconds
starting probe work**, checked between probes; an in-flight detector is allowed
to finish. Real flows run first, and are not subject to the probe limit. A rotating
probe-ID cursor prevents individual failed probes from monopolizing subsequent
batches. The cursor resets on processor restart, but pending records remain
durable. Deferred, failed and unattempted probes stay queued under the existing
retention policy. The processor's configured interval is the pause after a cycle,
not a deadline for the cycle itself.

Offline-host, bandwidth-anomaly and dead-connection detections run only against
normal real history; probes **do not certify historical/stateful detection
coverage**. A one-flow probe verifies stage execution, not every rule branch or
multi-flow aggregation threshold. Only hourly aggregates are long-term data;
the restart-safe identity/completion ledger and pending transient records expire
with their original send bucket after the 100-hour window, even when idle.

If both exporters report the same observed traffic, Sando adds both observations; it does not deduplicate across protocols. Avoid exporting the same traffic twice unless that is intentional.

## Configure NetFlow v5 on pfSense

Configuring NetFlow on pfSense is usually a two-step process.

First, install the `softflowd` package from:

```text
System -> Package Manager -> Available Packages
```

Search for `softflowd` and install it.

Second, go to:

```text
Services -> softflowd
```

Recommended settings:

- Enable softflowd: enabled
- Interface: LAN, plus any other interfaces you want to monitor
- Host: IP address of the machine running the `sando` backend container
- Port: `2055`
- Sample: `0`
- Max Flow: `8192`
- Hop Limit: unset
- NetFlow version: `5`
- Bidirectional Flow: unchecked
- Flow Tracking Level: full
- Flow Timestamp Precision: seconds
- Timeout General: `60`
- Other timeout settings: `60`
- MaxTimeout: `300`

Save the settings and confirm Sando starts receiving flows.

---

## Running tests

Run the automated regression suite from the repository root:

```powershell
python -m pytest tests
```

Tests use isolated databases, and collector transport tests use temporary
loopback UDP listeners. Mock application log helpers where they are used:
the real helpers read runtime configuration and may write files, insert
actions, or send cloud reports.

The Explore performance probe is a manual, opt-in tool outside test discovery.
Supply every endpoint explicitly; any failed request makes it exit nonzero:

```powershell
python tools\benchmark_explore.py http://127.0.0.1:8044/api/explore
```

Generated test results and client exports are ignored, not automated test source.

---

## Troubleshooting

Useful checks:

- Dashboard: `http://YOUR_SANDO_HOST:3030`
- API health: `http://YOUR_SANDO_HOST:8044/api/online/consolidated`
- Explore database health: `http://YOUR_SANDO_HOST:8044/api/online/explore`
- Confirm your firewall/router exports NetFlow v5 to `UDP/2055` or IPFIX v10 to `UDP/4739`.
- Confirm `SANDO_API_BASE_URL` points to a URL reachable from your browser.
- Check backend and dashboard container logs.
- Check for port conflicts before enabling sinkhole DNS on port `53` or DHCP on port `67`.
- If the Sando host/container itself is not showing traffic, confirm the server network is included in `LocalNetworks`.

Common symptoms:

- Dashboard loads but no data appears: check `SANDO_API_BASE_URL`, API health, and browser console errors.
- API is online but no flows appear: check the NetFlow/IPFIX target IP/port and firewall rules. For IPFIX, also check template refresh and missing-template logs.
- DNS sinkhole will not start: another DNS service may already be bound to port `53`.
- DHCP server will not work: another DHCP service may already own port `67`, or relay/local network settings may be incomplete.
- Multiple services exit immediately with status `0`, while DHCP/watchdog report a missing `insert_action` or sinkhole DNS reports a missing `insert_dns_queries_batch`: check for empty Python source modules. Commit `197c65e` accidentally emptied 37 modules. Use a corrected checkout or image, then rebuild/pull and recreate the backend container; restarting the same broken image will not fix it. Run `python -m pytest tests/test_process_startup.py` from the repository root to check source integrity and service imports without starting listeners.

Issues and feature requests can be submitted on GitHub.

### Conditional localhost polling

`GET /api/localhosts` returns an `ETag` for the complete JSON response. Save
the quoted value and send it in `If-None-Match` on later requests. An unchanged
response returns HTTP 304 with no body; keep the cached list. A changed response
returns HTTP 200 with the full list and a new ETag. If no cached list is
available, make an unconditional request. Scope the cache to the backend.

The validator covers all returned fields, including network details derived
from configuration. Activity updates can therefore change it frequently. Sando
still loads and serializes the list to compute the validator; the saving is in
network transfer, not database or serialization work.

### Conditional ignore-list polling

`GET /api/ignorelist` returns HTTP 200 with the existing JSON array (including
`[]` when empty) and a quoted `ETag` header. Send that header value back in
`If-None-Match` on subsequent polls. An unchanged policy returns HTTP 304 with
the same ETag and no body, without loading or serializing the list. A changed
policy returns HTTP 200 with the complete current array and its new ETag.
Weak validators and comma-separated validator lists are accepted, as is `*`.

The persistent revision uses random tokens updated by SQLite triggers in the
same transaction as every insert, policy-field update, or delete, including
imports and bulk cleanup. Updates to activity timestamps (`first_seen` and
`last_seen`) or counters (`times_seen`, `packets`, and `bytes`) do not change
the policy ETag or force policy downloads.
Tokens survive restarts, and new changes after a database restore do not reuse
an incrementing revision number. The list and ETag are read from one database
snapshot. The `added` field uses the stored added/insert timestamp (or null for
legacy entries without either), not the request time.

### Ignore-list port values

`POST /api/ignorelist` accepts destination ports from `0` through `65535`,
including numeric `0` for recorded ICMP flows. Decimal integer strings are
normalized to integers; `"*"` still means any port. Missing, null, empty, or
invalid ports return HTTP 400. The protocol field is named `protocol`.
Frontends must preserve zero rather than converting it to an empty string or
wildcard. See the [frontend handoff spec](docs/frontend-ignorelist-port-zero.md)
for the request contract and acceptance tests.

Rules match the source IP, destination IP, and destination service port
together, or the reversed IPs with that service port as the reply's source
port. Thus `A -> B:5555` ignores replies from `B:5555`, but does not ignore
independent connections from `B` to `A:5555`. Wildcards relax only their own
field. This applies to live tagging, historical-flow tagging, and alert cleanup.
Restart collectors after deploying the matching fix; existing stored tags are
not automatically rewritten and previously deleted alerts are not restored.

### Cleaning up host allow rules

See the [frontend activity and cleanup spec](docs/frontend-ignorelist-aging.md)
for API contracts, ETag handling, cleanup UX, and acceptance tests.

Each ignore rule stores nullable `first_seen` and `last_seen` timestamps directly.
It also stores integer counters initialized to zero: `times_seen` counts matching
real flow records, and `packets` and `bytes` sum those records' reported totals.
These are whole-rule totals since tracking began, not unique connections or
host-local statistics. Matching replies contribute their own totals.
NetFlow and IPFIX collectors update activity in batches, using local packet
arrival times for timestamps. All matching rules receive the full activity and
counters, including overlapping rules, while the existing first-match flow tag
is preserved. Synthetic probes and historical-flow retagging do not update
activity. Activity survives flow-history deletion. Rule activity and new flows
share a write transaction so failed batches can retry without double-counting.

`GET /api/ignorelist/ip/<ip_address>` returns these stored timestamps and counters;
`times_seen` is no longer derived from retained flow tags. The cleanup preview
also includes `times_seen`, `packets`, and `bytes`. Counters do not affect aging.

`GET /api/ignorelist/stale` previews cleanup using each rule's own `last_seen`,
without modifying rules or consulting flow history. It returns a JSON array:

```json
[
  {
    "ignorelist_id": "example-rule",
    "src_ip": "10.0.20.4",
    "dst_ip": "*",
    "dst_port": 443,
    "protocol": 6,
    "added": "2026-10-01 08:00:00",
    "enabled": 1,
    "last_seen": "2026-10-20 12:00:00",
    "times_seen": 12,
    "packets": 240,
    "bytes": 153600,
    "reason": "inactive"
  }
]
```

Reasons are `inactive` (`last_seen` is older than 30 days) or
`unknown_last_seen` (`last_seen` is null). Both enabled and disabled rules are
included. Rules exactly 30 days old, those with recent activity, and invalid
non-null dates are not selected. Creation dates and `first_seen` do not affect
cleanup. No candidates returns `[]`; database failures return HTTP `500` with
an `error` object. Preview results can change before a subsequent DELETE if
traffic or rules change.

`DELETE /api/ignorelist/stale` deletes those same candidates and returns
`deleted_count`. Cleanup remains explicit, not automatic. Null `last_seen`
values are eligible immediately; there is no grace period or creation-date
fallback. To accumulate an initial activity window, manually avoid cleanup for
the first 30 days.

Primary collector startup automatically performs an additive schema-only upgrade
for existing ignore-list databases. It preserves all rules and existing activity,
adds missing timestamps as null and missing counters as zero, and replaces the
legacy update trigger so activity changes do not invalidate the policy ETag.
Repeated startup does not reset activity or counters. Upgrade failures are logged
and prevent the collector from declaring initialization complete.

Deploy the updated backend and restart its services, including the primary
collector, to apply this repair. Do not delete or recreate the database. There is
no historical backfill or traffic recalculation. Continue to avoid cleanup during
the initial activity-collection window: null `last_seen` remains immediately
eligible. Host allow-list query failures return an API error rather than an empty
successful list. The conditional policy response remains unchanged and does not
include activity timestamps or counters.

---

## Configuration Reference

Configuration is stored in the `configuration` SQLite table and can be changed from the dashboard. The defaults below are based on the backend install configuration.

### Detection settings

| Key | Default | Description |
| --- | --- | --- |
| `NewHostsDetection` | `1` | Detect new hosts on the network. |
| `LocalFlowsDetection` | `0` | Detect local traffic, grouping TCP/UDP alerts by client, server, protocol, and service port. |
| `RouterFlowsDetection` | `0` | Detect flows involving configured router IPs. |
| `ForeignFlowsDetection` | `0` | Detect flows between non-local hosts, grouping TCP/UDP alerts by client, server, protocol, and service port. |
| `NewOutboundDetection` | `0` | Detect local clients connecting to non-local servers. |
| `NewInboundDetection` | `0` | Detect non-local clients connecting to local servers. |
| `GeolocationFlowsDetection` | `0` | Detect flows involving banned countries. |
| `BypassLocalDnsDetection` | `0` | Detect clients bypassing approved local DNS servers. |
| `IncorrectAuthoritativeDnsDetection` | `0` | Detect incorrect authoritative DNS behavior. |
| `BypassLocalNtpDetection` | `0` | Detect clients bypassing approved local NTP servers. |
| `IncorrectNtpStratrumDetection` | `0` | Detect incorrect NTP stratum behavior. |
| `DeadConnectionDetection` | `0` | Detect unanswered TCP flows last seen within seven days, normalized to a local source; alert details show the destination service port. |
| `ReputationListDetection` | `0` | Detect traffic to reputation-list networks. |
| `VpnTrafficDetection` | `0` | Detect VPN traffic. |
| `HighRiskPortDetection` | `0` | Detect traffic involving high-risk ports. |
| `ManyDestinationsDetection` | `0` | Detect sources talking to many destinations. |
| `PortScanDetection` | `0` | Detect port scanning behavior. |
| `TorFlowDetection` | `0` | Detect traffic to known Tor nodes. |
| `HighBandwidthFlowDetection` | `0` | Detect high-packet or high-byte flows. |
| `RogueDhcpDetection` | `0` | Detect DHCP servers not in the approved list. |
| `AlertOnCustomTags` | `0` | Alert on flows matching configured custom tags. |

Note: the current backend configuration key is spelled `IncorrectNtpStratrumDetection`.

`DeadConnectionDetection` only aggregates and tags eligible flow records whose
`last_seen` is within the past seven days, using the backend's local time.
Older records and records without `last_seen` do not contribute to candidate
groups. Packet and byte counters are lifetime totals for the selected records,
not seven-day traffic totals. Reverse-flow lookups still use all retained
history: a reply to any selected member excludes the entire normalized group.
Schema version 24 adds an index on `allflows(last_seen)` for this activity window.
The upgrade preserves existing flows and creates the index automatically at
collector startup. Initial index creation on large databases can take time and
temporarily contend with writers; allow the upgrade to finish before expecting
normal processing throughput.

`NewHostsDetection` checks each flow endpoint separately. IPv4 subnet-directed
broadcasts and `255.255.255.255` are not registered as devices and do not generate
new-host alerts or classification tasks. The real local peer on a broadcast flow
is still eligible for discovery. Valid IPv4 `/31` and `/32` hosts and IPv6 hosts
are preserved. Discovery enrichment also skips broadcast addresses already in
the inventory; existing bogus records are not automatically deleted.

`RogueDhcpDetection` still inspects UDP server replies from port `67` to port
`68` when `RemoveBroadcastFlows` is enabled. Servers listed in
`ApprovedDhcpServersList` or as a `LocalNetworks` router are approved.
Ignore-listed flows and configured multicast/link-local exclusions still apply.
Other flow detectors continue to honor broadcast suppression.

`LocalFlowsDetection` requires both endpoints inside `LocalNetworks` and excludes
configured router endpoints. `ForeignFlowsDetection` requires both endpoints
outside `LocalNetworks`. For both detections, TCP/UDP alerts use the higher-port
endpoint as the presumed client/source and the lower-port endpoint as the
server/destination.
Reply-direction alert flows are swapped accordingly, and temporary client ports
are omitted from the alert ID so replies and reconnects update one service alert.
This is a heuristic, not connection tracking. Equal ports retain the reported
direction; other protocols retain their existing direction and alert identity.
Stored network flows and other detectors are unchanged.

Existing local- and foreign-flow alerts are not deleted or merged, so a service
may create one new grouped alert after deployment. Level `2` notifies on its first
insertion; level `3` continues to notify on subsequent updates.

`NewOutboundDetection` requires a source inside `LocalNetworks` and a destination
outside all configured local networks. Traffic between local hosts is excluded,
even when the hosts are in different local subnets.

`NewInboundDetection` requires a source outside `LocalNetworks`, a destination
inside `LocalNetworks`, and a destination port less than or equal to the source
port. Like outbound detection, this is a port-based direction heuristic, not TCP
handshake tracking: it can flag unsuccessful attempts and misclassify unusual
port combinations. Equal ports retain the observed direction. Ignore-listed
flows and configured broadcast, multicast, and link-local exclusions are filtered
before detection.

Inbound alerts belong to the local destination host and identify the remote
client and local service port. Repeated flows with the same source, destination,
protocol, and destination port update the same alert. The setting defaults to `0`
(disabled); use `1` to record alerts, `2` to also notify on new alerts, or `3` to
also notify on updates, subject to the local host's notification/exclusion settings.
Restart the primary collector after deploying to add the default setting to
existing configurations without overwriting existing values. Enable it through
the configuration API or dashboard; no database schema migration is required.

Approved DNS/NTP server settings are used by detections; collector startup does
not automatically create allowlist rules for them. Existing rules are preserved
and can be removed manually through the allowlist UI or API.

### Network and flow settings

| Key | Default | Description |
| --- | --- | --- |
| `LocalNetworks` | `[]` | Local network CIDRs. |
| `OtherNetworks` | empty | Named CIDRs used for geolocation labels and reputation-destination exclusions. |
| `StartCollector` | `1` | Start the NetFlow collector. |
| `StartIpfixCollector` | `1` | Start the independent IPv4/IPv6 IPFIX v10 collector. |
| `StartSynthetics` | `1` | Send ten synthetic UDP probes/minute to each enabled flow collector. |
| `ScheduleProcessor` | `1` | Enable scheduled flow processing. |
| `ProcessRunInterval` | `60` | Detection processor interval in seconds. |
| `CollectorProcessingInterval` | `60` | Processing interval in seconds for both flow collectors. |
| `ProcessingInterval` | `60` | General processing interval. |
| `CleanNewFlows` | `1` | Clean transient new-flow records after processing. |
| `RemoveBroadcastFlows` | `1` | Exclude broadcast flows from ordinary flow detections; rogue-DHCP replies are still inspected. |
| `RemoveMulticastFlows` | `1` | Remove multicast flows from processing. |
| `RemoveLinkLocalFlows` | `1` | Remove link-local flows from processing. |
| `DnsResolverTimeout` | `3` | DNS resolver timeout. |
| `DnsResolverRetries` | `1` | DNS resolver retry count. |
| `MaxUniqueDestinations` | `30` | Threshold for many-destination detection. |
| `MaxPortsPerDestination` | `15` | Threshold for port-scan detection. |
| `HighRiskPorts` | `135,137,138,139,445,25,587,22,23,3389` | Ports treated as high risk. |
| `BandwidthAnomalyMuliplierThreshold` | `10` | Multiplier of P99 hourly bytes for bandwidth anomalies. |
| `MaxPackets` | `30000` | Packet threshold for high-bandwidth detection. |
| `MaxBytes` | `30000000` | Byte threshold for high-bandwidth detection. |
| `TrafficStatsPurgeIntervalDays` | `31` | Age in days before traffic stats are purged. |

`OtherNetworks` uses comma-separated `NAME=CIDR` entries, for example
`REMOTE=192.0.2.0/24,CLOUD=2001:db8:2::/64`. Reputation detection skips
destinations inside these IPv4/IPv6 ranges, even when a broader reputation
entry matches or the reputation data was already loaded. Invalid entries are
logged and ignored; other destinations are still checked. This does not
reclassify the networks as local or suppress other detection types.

Bandwidth anomalies compare the current clock hour's accumulated bytes against
`BandwidthAnomalyMuliplierThreshold × P99(previous 100 completed hours)`.
P99 uses linear interpolation (inclusive percentile); the current hour is
excluded from the baseline. All 100 historical hours must have traffic statistics;
missing hours are not assumed to be zero. There is no absolute volume floor.
The multiplier defaults to `10` for new configurations. Existing configured values
are preserved; set `BandwidthAnomalyMuliplierThreshold` to `10` to adopt the
recommended multiplier on an existing installation. Alert grouping, repeated
sighting counts, and notification levels are unchanged.

The backend also removes `dbperformance` records older than 180 days at startup.

### Approved lists and tuning

| Key | Default | Description |
| --- | --- | --- |
| `ApprovedLocalNtpServersList` | empty | Approved local NTP servers. |
| `ApprovedLocalDnsServersList` | empty | Approved local DNS servers. |
| `ApprovedAuthoritativeDnsServersList` | empty | Approved authoritative DNS servers. |
| `ApprovedNtpStratumServersList` | empty | Approved NTP stratum servers. |
| `ApprovedVpnServersList` | empty | Approved VPN servers. |
| `ApprovedHighRiskDestinations` | empty | Destinations allowed for high-risk-port flows. |
| `ApprovedDhcpServersList` | empty | Approved DHCP servers for rogue DHCP detection. |
| `IgnoreListEntries` | `[]` | Ignore-list entries. |
| `TagEntries` | `[]` | Custom tag entries. |
| `AlertOnCustomTagList` | empty | Custom tags that should generate alerts. |

### Geolocation, reputation, ASN, and Tor

| Key | Default | Description |
| --- | --- | --- |
| `BannedCountryList` | `North Korea,Iran,Russia,Ukraine,Georgia,Armenia,Azerbaijan,Belarus,Syria,Venezuela,Cuba,Myanmar,Afghanistan` | Countries used by geolocation flow detection. |
| `MaxMindAPIKey` | empty | MaxMind API key, if used for geolocation data. |
| `ReputationUrl` | `https://iplists.firehol.org/files/firehol_level1.netset` | One reputation list URL or comma-separated URLs. Feeds are merged with duplicate networks removed; all feeds must download and validate before replacing the snapshot. |
| `ReputationListRemove` | `192.168.0.0/16,0.0.0.0/8,224.0.0.0/3,169.254.0.0/16` | Networks removed from imported reputation lists. |
| `TorNodesUrl` | `https://www.dan.me.uk/torlist/?full` | Tor node list URL. |
| `ImportAsnDatabase` | `1` | Import IP-to-ASN data. |
| `ImportServicesList` | `1` | Import network service/port metadata. |
| `IntegrationFetchInterval` | `86400` | Sleep in seconds between integration fetch cycles, including Explore rebuilds. Read when fetch starts. |

### Discovery and DNS history

| Key | Default | Description |
| --- | --- | --- |
| `DiscoveryReverseDns` | `0` | Enable reverse DNS discovery. |
| `DiscoveryPiholeDhcp` | `0` | Import DHCP leases from Pi-hole. |
| `EnableLocalDiscoveryProcess` | `0` | Enable local discovery process. |
| `DiscoveryProcessRunInterval` | `28800` | Discovery run interval in seconds. |
| `DiscoveryNmapOsFingerprint` | `0` | Enable nmap OS fingerprinting. |
| `StorePiHoleDnsQueryHistory` | `0` | Store Pi-hole DNS query history. |
| `PiholeUrl` | empty | Pi-hole API URL. |
| `PiholeApiKey` | empty | Pi-hole API key. |
| `PiHoleDnsFetchRecordSize` | `10000` | Number of Pi-hole DNS records to fetch. |
| `PiHoleDnsFetchInterval` | `3600` | Pi-hole DNS fetch interval in seconds. |
| `PiholeFetchInterval` | `3600` | Shared DNS fetch interval in seconds for Pi-hole, AdGuard Home, and Miren. Also sets Miren's query lookback window. |
| `StoreAdGuardDnsQueryHistory` | `0` | Store AdGuard Home DNS query history. |
| `AdGuardUrl` | empty | AdGuard Home URL. |
| `AdGuardUsername` | empty | AdGuard Home username. |
| `AdGuardPassword` | empty | AdGuard Home password. |
| `StoreMirenDnsQueryHistory` | `0` | Store Miren DNS query history. |
| `MirenUrl` | empty | Miren API URL. |
| `DnsResponseLookupResolver` | empty | Resolver used to fill missing DNS response data. |
| `PerformDnsResponseLookupsForInvestigations` | `0` | Enable DNS response lookups for investigations. |

Some AdGuard keys may be created by the UI or integrations rather than seeded in the initial install configuration.

The obsolete `MirenFetchInterval` setting is removed at startup. Miren uses
`PiholeFetchInterval` (DNS Fetch Interval) instead, defaulting to 3600 seconds.

### Notifications

| Key | Default | Description |
| --- | --- | --- |
| `TelegramEnabled` | `0` | Enable Telegram notifications. |
| `TelegramBotToken` | empty | Telegram bot token. |
| `TelegramChatId` | empty | Telegram chat ID. |
| `DiscordEnabled` | `0` | Enable Discord webhook notifications. |
| `DiscordWebhookUrl` | empty | Discord webhook URL. |

Sensitive notification values are obscured by default in the dashboard configuration UI.

Telegram and Discord flow notifications include uppercase local inventory descriptions
beside both source and destination IP addresses when available. Endpoints without a
local description retain their original formatting.

### Optional services

| Key | Default | Description |
| --- | --- | --- |
| `SinkHoleDns` | `0` | Enable sinkhole DNS server on port `53`. |
| `DhcpServer` | `0` | Enable Sando DHCP server on port `67`. |
| `DhcpPassiveMonitoring` | `0` | Enable passive DHCP monitoring. |

The sinkhole DNS server responds with `NXDOMAIN` and records queries. This can help profile or block selected IoT behavior, but it conflicts with other DNS services on port `53`.

### Cloud/API opt-in settings

| Key | Default | Description |
| --- | --- | --- |
| `SendConfigurationToCloudApi` | `0` | Send instance configuration to the Sando cloud API. |
| `SendErrorsToCloudApi` | `0` | Send error reports to the Sando cloud API. |
| `SendDeviceClassificationsToHomelabApi` | `0` | Upload device classifications. |

These settings are disabled by default. Review what each option sends before enabling it.

### System metadata

| Key | Default | Description |
| --- | --- | --- |
| `DatabaseSchemaVersion` | current backend schema version | Stored database schema version. |

---

## Screenshots

### Dashboard

![Landing page](assets/{BCC535B4-5F5E-4023-B5D7-CE7DE7AEE540}.png)

### Host View

![Host View](assets/{C547E506-22B3-4DB3-87A6-C175C23C660F}.png)

### Alerts

![Alert Listing](assets/{821572B7-8FAC-4FC2-945C-3818026092DE}.png)

### Flow Explorer

The fetch process rebuilds Explore at startup and once per integration fetch cycle.
Flows are aggregated in SQLite before enrichment; the previous Explore snapshot stays
available until the replacement and its indexes are ready. Rebuilds require temporary
disk space for SQLite aggregation and the replacement table. An abruptly terminated
rebuild can leave an `explore_staging_...` table in the Explore database.

![Flow Explorer](assets/{E80E5B2B-336D-4098-9203-3E89D35667BB}.png)

### Settings Page

![Settings](assets/{77E0E130-E8A7-4BEF-A63A-B711C69BA261}.png)

---

## Contributing

Contributions are welcome. Bug fixes, feature work, documentation improvements, and integration examples are all useful.

---

## License

Sando is licensed under the GNU Affero General Public License v3 (AGPLv3). See `LICENSE` for details.

---

## Community

- Reddit: [r/SandoSecurityAndDhcp](https://www.reddit.com/r/SandoSecurityAndDhcp/)
- YouTube: [@SandoSecurityAndDhcp](https://www.youtube.com/@SandoSecurityAndDhcp)
- GitHub: [mayberryjp/sando](https://github.com/mayberryjp/sando)

If Sando is useful, consider starring the project on GitHub.
