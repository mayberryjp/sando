# Frontend spec: ignore-list activity and cleanup

## Goal

Use the backend's per-rule activity timestamps and counters for ignore-list
activity displays and stale-rule cleanup. Keep policy caching separate from
activity refreshes.

The backend now stores `first_seen`, `last_seen`, `times_seen`, `packets`, and
`bytes` directly on each rule instead of deriving activity from retained flow
tags. These are read-only frontend fields; no activity-update requests are
required.

## Activity semantics

- `added`: when the rule was created; not used for cleanup.
- `first_seen`: earliest observed matching real traffic since tracking began.
- `last_seen`: most recent observed matching real traffic since tracking began.
- `times_seen`: number of matching real flow records observed since tracking
  began, not unique connections, UDP datagrams, or packets.
- `packets`: sum of the packet totals reported by those matching flow records.
- `bytes`: sum of the byte totals reported by those matching flow records,
  measured in bytes, not bits.
- Counters are integers initialized to `0`. Display zero as zero, not as missing.
  Forward records and matching reply records each contribute their full totals.
  Repeated exporter reports count as separate collected records; these are not
  deduplicated unique-connection statistics.
- Activity timestamps are nullable. Display null as **"Not observed"**, not
  "Never used", zero, the current time, or the creation date.
- NetFlow and IPFIX collectors persist activity in batches using packet arrival
  times. Updates are not instantaneous and do not use historical flow start times.
- All matching enabled rules receive activity and the full counters, including
  overlapping rules. Do not sum rule counters to calculate unique network
  traffic: the same record can contribute to multiple rules.
  Disabled rules retain their totals but do not receive new activity updates.
- Synthetic probes and historical-flow retagging do not update activity.
- Activity and counters survive deletion of stored flow history. Failed flow
  transactions roll back counter updates before a collector batch is retried.
- Timestamps and counters describe the entire rule, not activity limited to the
  host whose detail page is open or the selected chart time range.

There is no historical backfill. Backend startup upgrades the schema while
preserving all rules and any existing activity. Missing timestamps start as null
and missing counters start at zero. A null timestamp means no observation has
been recorded by the new tracking, not proof that the rule never matched before.
Counters do not include traffic predating their initialization. Deleting and
recreating a rule starts new activity and counter totals.

### Timestamp display

Values use backend-local wall-clock strings in `YYYY-MM-DD HH:mm:ss` format,
without an offset or timezone identifier. Preserve nulls. Do not append `Z` or
silently treat these values as UTC or browser-local times. Display the supplied
wall-clock value with a "Server local time" label unless the application already
has an authoritative server-timezone conversion mechanism.

Cleanup eligibility is decided by the server, not a browser-clock comparison.

## API contracts

### 1. Policy list: `GET /api/ignorelist`

The response shape is unchanged. HTTP 200 returns an array of enabled rules:

```json
[
  {
    "ignorelist_id": "example-rule",
    "src_ip": "10.0.20.4",
    "dst_ip": "*",
    "dst_port": 443,
    "protocol": 6,
    "added": "2026-10-01 08:00:00"
  }
]
```

**This endpoint does not include activity timestamps or counters.** Do not assume
`first_seen`, `last_seen`, `times_seen`, `packets`, or `bytes` will appear after a
refresh, or invent activity values from `added`. There is no new all-rules
activity endpoint in this change.

#### ETag handling

1. On HTTP 200, replace the cached policy array and save the quoted `ETag` header.
2. Send that exact value in `If-None-Match` on subsequent policy requests.
3. On HTTP 304, retain the cached policy. There is no JSON body to parse.
4. If there is no cached policy body, make an unconditional request.
5. Scope the cache and validator to the backend/site being queried.

Timestamp-only and counter-only updates leave the policy ETag unchanged.
Inserts, deletes, and policy-field updates invalidate it, including stale-rule
deletion.

**An unchanged policy ETag does not mean activity or cleanup candidates are
unchanged.** Do not use it to skip requests to the activity or preview endpoints.
Do not add timestamps or counters to the cached policy representation.

### 2. Host details: `GET /api/ignorelist/ip/<ip_address>`

The existing endpoint returns enabled rules whose stored source or destination
equals the requested IP. It does not expand wildcard endpoints into every
potentially matching host.

Its date fields and `times_seen` now come from stored rule activity.
`packets` and `bytes` are additional response fields:

```json
[
  {
    "id": "example-rule",
    "src_ip": "10.0.20.4",
    "dst_ip": "*",
    "dst_port": 443,
    "protocol": 6,
    "times_seen": 12,
    "packets": 240,
    "bytes": 153600,
    "first_seen": "2026-11-25 09:00:00",
    "last_seen": "2026-12-01 10:30:00"
  }
]
```

- This endpoint uses `id`, not `ignorelist_id`.
- Both timestamp fields can be null.
- `times_seen` has changed meaning: it is now the persistent count of matching
  real flow records since tracking began, not a retained-flow-history statistic.
- Display `times_seen` as "Matched flow records", with separate "Packets" and
  "Bytes" totals. Byte formatting may use readable units, but retain the raw
  numeric byte value for calculations.
- Do not derive these totals from tagged flows, sum host-local traffic to
  reconstruct them, or reset them when flow history is cleared.
- Refresh host details on opening the page and through the existing activity
  refresh mechanism, independently of policy ETag results.
- Database and query failures return HTTP 500 with a JSON `error` field. Show
  an error state, not "No allow rules"; only a successful empty array means
  no matching rules were found.

### 3. Cleanup preview: `GET /api/ignorelist/stale`

HTTP 200 returns the current candidates, ordered by `ignorelist_id`:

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

| Field | Handling |
| --- | --- |
| `ignorelist_id` | Rule identifier; use as row key |
| `enabled` | Integer `0` or `1`; display disabled candidates too |
| `added` | Stored creation timestamp or null; informational only |
| `last_seen` | Stored rule activity timestamp or null |
| `times_seen` | Persistent matching real flow-record count; integer |
| `packets` | Persistent matching packet total; integer |
| `bytes` | Persistent matching byte total; integer |
| `reason` | `inactive` or `unknown_last_seen` |

Reason labels:

- `inactive`: **"No observed matches for more than 30 days"**.
- `unknown_last_seen`: **"No recorded activity"**.

`no_flow_history` is no longer returned. Remove it from current-backend reason
types and UI explanations; do not describe cleanup as inspecting flow tags.

Eligibility is exactly:

```text
last_seen is null OR last_seen is strictly older than 30 days
```

- There is no fallback to `added` or `first_seen`.
- Counters do not affect cleanup eligibility.
- Newly created rules with null `last_seen` are eligible immediately.
- Both enabled and disabled rules can be candidates.
- A rule exactly 30 days old is not yet eligible.
- Invalid non-null dates are not selected by the backend.
- No candidates returns `[]`.
- Database failures return HTTP 500 with a JSON `error` field. Show an error
  state, not an empty/success state.

Preview is read-only. Fetch it whenever the cleanup view opens and after a
successful cleanup. It has no activity ETag contract.

### 4. Bulk cleanup: `DELETE /api/ignorelist/stale`

No request body or ID list is required. HTTP 200 returns:

```json
{
  "message": "Stale ignorelist entries deleted successfully",
  "deleted_count": 4
}
```

The server re-evaluates eligibility when DELETE executes. It deletes **all
currently eligible rules**, not a submitted selection or a frozen preview.
Activity and policy can change between preview and deletion, so the count may
differ from the preview count. Do not present this action as "Delete selected".

On failure, HTTP 500 returns:

```json
{"error": "Failed to delete stale ignorelist entries"}
```

Show the error without reporting successful deletion. On success, report the
actual `deleted_count`, including zero, and refresh the preview, policy list,
and any visible host details.

## Cleanup UX

1. Provide an explicit, user-triggered preview and bulk-delete action.
2. Show candidate count, rule scope, enabled state, last seen, and reason.
   Include matched flow-record, packet, and byte totals in candidate details.
3. Require confirmation before bulk deletion. Suggested text:

   > Delete all currently eligible ignore rules? This includes rules with no
   > recorded activity and rules last seen more than 30 days ago. Newly created
   > rules with no recorded activity are included. Eligibility is checked again
   > when deletion runs.

4. Do not schedule automatic cleanup or implement an implicit grace period.
5. Do not automatically delete rules on page load or after fetching a preview.
6. During initial rollout, operators will manually avoid cleanup for 30 days
   to allow activity to accumulate. This is operational guidance, not a
   frontend timer, feature flag, or server-enforced protection.

Existing create/delete requests, port-zero handling, wildcard values, and
directional matching semantics remain unchanged. Preserve numeric port `0`;
see the [port-value handoff](frontend-ignorelist-port-zero.md).

## Acceptance tests

| Case | Expected behavior |
| --- | --- |
| Policy GET returns 200 with ETag | Cache array and validator |
| Policy GET returns 304 | Keep array; do not parse an empty body |
| Matching traffic updates timestamps/counters but policy returns 304 | Independently refreshed host activity and preview can still change |
| Host timestamp is null | Show "Not observed"; no creation-date fallback |
| Timestamp has no timezone offset | Display as server-local wall-clock time without invented UTC conversion |
| New rule has no observed traffic | Show counters as `0` and timestamps as "Not observed" |
| Two matching records report 3/7 packets and 100/900 bytes | Show `times_seen: 2`, `packets: 10`, `bytes: 1000` |
| A forward record and its matching reply are collected | Count both records and both reported packet/byte totals |
| Overlapping rules match the same traffic | Each receives full counts even though only one flow tag is retained |
| Stored flow history is cleared | Stored counters and timestamps remain unchanged |
| A flow transaction fails and is retried | Count each successfully persisted record once, not once per attempt |
| Synthetic probe matches a rule | No changes to the rule's activity or counters |
| New rule has null `last_seen` and a recent `added` | Preview shows it as `unknown_last_seen` |
| Null `last_seen` but non-null `first_seen` | Still eligible; no fallback |
| Last seen is exactly 30 days old | Server excludes it until strictly older |
| Disabled rule is stale | Preview includes it and marks it disabled |
| Preview returns `[]` | Show a genuine no-candidates state |
| Preview returns HTTP 500 | Show an error, not "No stale rules" |
| Host details return HTTP 500 | Show an error, not an empty allow-list state |
| Traffic changes between preview and DELETE | Accept server count; refresh instead of assuming preview IDs were deleted |
| Cleanup deletes zero rules | Show zero; do not substitute preview count |
| Cleanup returns HTTP 500 | Show failure; no success notification |
| Cleanup succeeds | Refresh policy, preview, and visible host details |
| Existing rule uses destination port zero | Keep `0`, not blank or wildcard |

## Deployment boundary

Deploy the updated backend and restart its services, including the primary
collector. Primary collector startup automatically adds missing activity columns
and replaces the legacy ETag update trigger. Rules, existing timestamps, counters,
and policy revision tokens are preserved; the upgrade itself does not change the
policy representation. Repeated startup does not reset activity.

This is a schema-only upgrade: missing timestamps are null, missing counters are
zero, and historical traffic is not backfilled or recalculated. Do not delete or
recreate the database. The frontend must not attempt schema repair or synthesize
activity. Operators should still manually avoid cleanup during the initial
30-day activity-collection window.
