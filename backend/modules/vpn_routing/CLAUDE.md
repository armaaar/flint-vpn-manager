# modules/vpn_routing — groups, tunnels, device → group assignment

Groups (VPN / NoVPN / NoInternet), ProtonVPN tunnels (kernel WireGuard,
OpenVPN, proton-wg TCP/TLS), device assignment, server selection, and the
profile store + its router backup. Read first:
`docs/internals/tunnel-strategy-internals.md`, `proton-wg-internals.md`,
`smart-protocol.md`, `server-switch-internals.md`, `source-of-truth.md`,
`router-layer-internals.md`, `proton-api-gotchas.md`.

## Shape

- `domain/` — pure: `profile_keys` (local profile ↔ router rule matching
  by `(vpn_protocol, peer_id|client_id|tunnel_name)`), `server_selection`
  (scoring, scope filters, blacklist), `naming` (`pwg_mac_*`).
- `application/` — `VPNService` (facade the routes use) composing
  `ProfileService` (CRUD, type/server/protocol changes), `AssignmentService`
  (device → group), `SmartProtocolManager`, `tunnel_strategy` (one strategy
  per protocol), `protocol_limits`, `profile_healer`, `profile_list_builder`
  (canonical group list), `backup_service` (profile store ↔ router backup),
  `group_directory` (group ipsets / dnsmasq instances / members — what other
  modules read through `module.py`).
- `adapters/outbound/` — `RouterAPI` (`RouterHub` + facades: `policy`,
  `tunnel`, `firewall`, `devices` = `router_assignments`, `wireguard`,
  `openvpn`, `proton_wg`, plus `ipset_ops`, `noint`), `proton_api`,
  `latency_probe`.
- `adapters/inbound/` — HTTP (`http_profiles`, `http_assignments`,
  `http_proton_login` — never log its request bodies), MCP tools, background jobs (`auto_optimizer`, `device_tracker`).

Application code reaches router pieces only through the injected router
(`router.ipset_ops`, `router.noint`, …), never by importing adapters.

## Rules that bit us

Generic router shell rules (pgrep -f, busybox, sftp, includes, the fwmark
map) and the transport/coordinator rules live in `backend/shared/CLAUDE.md`.

- **Firmware ≥ 4.11 checks VPN IP conflicts**: a kernel WG tunnel stays
  "connecting" while any local interface holds its address (10.2.0.2), unless
  `network.<ifname>.gl_vpn_instance=1`. Every `protonwgN` needs that marker
  section (disabled, `proto=none`, no device, so no network reload). See
  `build_gl_vpn_instance_marker_cmds` and proton-wg-internals.md.
- **GL only VPN-routes `lan`/`guest` by default**: its `VPN_PREROUTING_HOOK`
  jumps to mangle `ROUTE_POLICY` only for `-i br-lan`/`-i br-guest`, and zone
  forwardings to the VPN zones are only made from those. Every app network must
  be in `route_policy.global.append_source_if` (space-separated; GL validates
  each with `ubus call network.interface.<if> status`; applied by a
  `vpn-client restart`). lan_access's `sync_vpn_source_ifs` keeps it in sync.
- **Never accept "mark != 0" in FORWARD without an `-o` VPN interface** — it
  lets VPN-grouped devices reach other LAN bridges. Accepts are scoped to
  `-o wgclient+/ovpnclient+/protonwg+/fvsv+` (`vpn_egress_accept_rules`).
- `vpn-client restart` flushes every `src_mac_*` ipset; proton-wg uses
  `pwg_mac_*` + `.macs` files so its assignments survive. Kernel WG/OVPN
  assignments live in `route_policy.*.from_mac` (router is the truth).
- dns_mark (GL's pre-routing DNS marker) only rebuilds on a vpn-client
  restart: after any assignment change call `rebuild_mangle_rules()`
  (proton-wg) and `sync_kernel_dns_marks()` (kernel WG/OVPN).
