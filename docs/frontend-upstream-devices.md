# Upstream device assignments

Use `GET /api/localhosts/upstream-devices` to populate the selector. It returns
inventory records with `ip_address`, `mac_address`, `local_description`, and
`icon`, restricted to `FIREWALL`, `NETWORK_SWITCH`, `ROUTER`, `VPN_TUNNEL`, and
`WIFI_ACCESS_POINT`. An IP or MAC may be null; use the IP when present,
otherwise the MAC. Exclude the device being edited from its own selector.
`VPN_TUNNEL` is also available in the `GET /api/devices` classification list.

`GET /api/localhosts` and `GET /api/localhosts/<ip-or-mac>` return an
`upstream_devices` array of IP or MAC identifiers, initially `[]`. To replace
the selection, send for example:

```json
PUT /api/localhosts/192.0.2.40
{"upstream_devices": ["192.0.2.4", "192.0.2.5"]}
```

Omit the field to retain the selection; send `[]` to clear it. References must
exist in the inventory and have an eligible category. Self-references,
duplicates (including IP and MAC of the same device), and invalid values
return HTTP 400 without applying the classification update. A missing target
returns 404 and database failures return 500.

The backend stores the current IP when one is available, otherwise the MAC.
Assignments follow identifier changes and are removed if an upstream device is
deleted or reclassified to an ineligible category. The array represents upstream
devices, not a reverse list of clients. Reciprocal or cyclic relationships
between distinct devices are allowed for mesh topologies.
