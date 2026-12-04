# modules/devices — the live device list, labels, reserved IPs

Who is on the LAN, read live from the router every time (never cached on
disk). Assigning a device to a group is **VPN routing**
(`modules/vpn_routing`, `AssignmentService`), not this module.

## Shape

- `domain/devices.py` — pure: `compose(...)` merges DHCP leases, gl-clients
  details, NDP (IPv6), static leases, group assignments and the
  IP → LAN-network map into one record per MAC; MAC / IPv4 validation.
- `application/service.py` — `DevicesService`: `list_devices` (5s cache;
  the SSE tick invalidates it every 10s), `set_label`, `reserve_ip`,
  `release_ip`, and raw reads (`get_dhcp_leases`, `get_client_details`,
  `get_arp_entries`) that other modules use (lan_access).
- Ports: `DeviceRouter` (the inventory adapter), `AssignmentSource`
  (vpn_routing's `device_assignments`, injected by `bootstrap.py`),
  `NetworkSource` (`peers.LanNetworks` → lan_access service).
- `adapters/outbound/router_devices.py` — `RouterDeviceInventory`: leases,
  gl-clients + ARP + iwinfo assoc lists, NDP, static leases (`fvpn_<mac>`
  dhcp hosts), gl-client alias/class labels. VPN assignment (route_policy
  `from_mac`, ipsets) belongs to vpn_routing; it reaches this module only
  through `assignments=` (wired in bootstrap).

## Rules

- Sources fail independently: a failing read degrades to empty, the list
  still renders. Display name = label (gl-client alias) > hostname > MAC.
- Labels are router-canonical (`gl-client.<section>.alias/class`) — never
  stored locally; the GL UI sees the same names.
- Reserving an IP removes every other lease for the MAC first (GL's own
  and ours).
- The cache is invalidated on `AssignmentChanged` / `GroupDeleted` and by
  every write here.
- Peers are looked up lazily (`bootstrap.build_modules` passes
  `lambda: lan.service()`): devices unlocks before lan_access, and either
  may be None while locked.
