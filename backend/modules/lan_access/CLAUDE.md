# modules/lan_access — LAN networks and cross-network access

Networks (SSID + bridge + fw3 zone + DHCP), zone forwardings between them,
WiFi client isolation, per-network IPv6, and per-device exceptions. Router
details: `docs/internals/router-features-translation.md` (LAN sections) and
`docs/internals/router-reference.md` (zone naming, MediaTek constraints).

## Shape

- `domain/networks.py` — pure: access matrix, zone-id generation
  (`fvpn_` + ≤6 chars: fw3 zone names max 11), subnet pick (192.168.10+),
  exception validation (no same-network exceptions), stale prune, devices
  in a subnet (leases + ARP for static IPs).
- `application/service.py` — use cases over the ports in `ports.py`:
  `LanRouter` (the router adapter), `LanStore` (config.json `lan_access`:
  `exceptions`, `rules` intent), `DeviceSource` (the devices module's
  service, `adapters/outbound/peers.py`), `MdnsReflector` (legacy bridge to
  the router hub's `firewall` facade until mDNS moves here).
- `adapters/outbound/router_lan_access.py` — UCI/iptables/ip-rule work.
  `RouterAPI.lan_access` returns this adapter (via `build_router_adapter`)
  so legacy code can still read `get_networks()`.

## Rules

- The router is the truth for networks and forwardings. Only exceptions and
  the last-saved rule intent live in config.json.
- `apply_device_exceptions` runs on **every** unlock and after every subnet
  change, even with zero exceptions: it installs the priority-50
  LAN-destined ip rules (`to <subnet> lookup 9910`) that keep the router's
  own DNS replies off the fwmark/WAN route (ChromeCast incident,
  debugging-catalogue.md). Never gate it on "has exceptions".
- Changing the subnet list (create, delete, enable/disable) → re-apply
  exceptions, re-sync mDNS, re-sync GL's VPN source list, publish
  `NetworksChanged`.
- Creating a bridge is the one place allowed to `ifup` (CommandGuard
  override, documented in the adapter). WiFi driver reloads on firmware
  ≥ 4.11 `sync` + reboot instead of `rmmod mt_wifi` (it panics the router;
  `_reload_wifi_driver`).
- Exceptions may use a CIDR on either side ("entire network ↔ printer");
  pruning must accept both forms.
- VPN-marked FORWARD accepts are per VPN egress interface
  (`vpn_egress_accept_rules`); never a blanket mark accept — it defeats zone
  isolation.
- WiFi: compute `BssidNum` and `ra<N>`/`rax<N>` **per radio** from UCI
  (`_RADIOS`). The radios differ since firmware 4.11 (mesh AP on 5G).
- Only app-created networks (`fvpn_*`) may be deleted; GL's own networks use
  anonymous firewall sections the delete code can't clean.
- Every app network must be in `route_policy.global.append_source_if`
  (`sync_vpn_source_ifs`) or its devices never reach VPN routing.
