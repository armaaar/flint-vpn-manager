# backend/router — working notes

Everything here ends up as shell commands on the live router. Root `CLAUDE.md`
"Router Interaction Safety Rules" apply to every command you generate or run.
Layering (SSH → tools → facades) is in `docs/internals/router-layer-internals.md`.
The SSH transport and CLI tools moved to `backend/shared/router/`; the facades
here move into their modules during the Phase 3 migration
(`backend/modules/CLAUDE.md`).

## Rules that bit us (facade-specific)

Generic router shell rules (pgrep -f, busybox, sftp, includes, the fwmark
map) and the transport/coordinator rules live in `backend/shared/CLAUDE.md`.

- WiFi: compute `BssidNum` and `ra<N>`/`rax<N>` **per radio** from UCI
  (`lan_access._RADIOS`). The radios differ since firmware 4.11 (mesh AP on 5G).
- **Never `rmmod mt_wifi` on firmware ≥ 4.11** — it panicked the router and the
  unflushed UCI commit was lost. `_reload_wifi_driver` syncs + reboots there.
  Run `sync` after committing UCI before any risky step.
- **Firmware ≥ 4.11 checks VPN IP conflicts**: a kernel WG tunnel stays
  "connecting" while any local interface holds its address (10.2.0.2), unless
  `network.<ifname>.gl_vpn_instance=1`. Every `protonwgN` needs that marker
  section (disabled, `proto=none`, no device, so no network reload). See
  `build_gl_vpn_instance_marker_cmds` and proton-wg-internals.md.
- Only app-created networks (`fvpn_*`) may be deleted; GL's own networks use
  anonymous firewall sections the delete code can't clean.
- **GL only VPN-routes `lan`/`guest` by default**: its `VPN_PREROUTING_HOOK`
  jumps to mangle `ROUTE_POLICY` only for `-i br-lan`/`-i br-guest`, and zone
  forwardings to the VPN zones are only made from those. Every app network must
  be in `route_policy.global.append_source_if` (space-separated; GL validates
  each with `ubus call network.interface.<if> status`; applied by a
  `vpn-client restart`). `RouterLanAccess.sync_vpn_source_ifs` keeps it in sync.
- **Never accept "mark != 0" in FORWARD without an `-o` VPN interface** — it
  lets VPN-grouped devices reach other LAN bridges. Accepts are scoped to
  `-o wgclient+/ovpnclient+/protonwg+/fvsv+` (`vpn_egress_accept_rules`).

Split VPNs moved to `backend/modules/split_vpn/` (see its `CLAUDE.md`).
