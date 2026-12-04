# Backend Modules

Detailed descriptions of the legacy Python modules (files) in the backend. For the package layout and dependency graph, see [backend-structure.md](backend-structure.md).

Bounded-context **modules** (`backend/modules/<name>/`) are documented in
their own `CLAUDE.md` and internals doc. Today: `activity` →
[activity-internals.md](activity-internals.md), `vpn_bypass`, `lan_access`, `dns_filtering`, `split_vpn` →
[split-vpn-internals.md](split-vpn-internals.md)
(their `CLAUDE.md`). Shared kernel
(`backend/shared/`) → [backend/shared/CLAUDE.md](../../backend/shared/CLAUDE.md).

### `bootstrap.py` — composition root + app factory
`create_app()` configures logging, registers the legacy blueprints and every
module (`build_modules()`: blueprint + `on_unlock(ctx)` / `on_lock()` hooks run
by the registry), and serves the static frontend. `start_sops_auto_unlock()`
unlocks from SOPS at startup. `app.py` is only the entry point.

## Top-Level Modules

### `app.py` — Flask REST API + SSE
Main server. Thin routing layer that delegates to `VPNService`. All API endpoints, SSE stream. Backup-to-router and auto-restore-on-unlock helpers. Runtime state (router, proton, service instances) lives in `service_registry.py`.

### `service_registry.py` — Runtime service singleton lifecycle
Holds `ProtonAPI`, `RouterAPI`, and `VPNService` instances plus the `session_unlocked` flag. Lazy-init for router and proton; explicit `reset()` on lock. Tests patch `registry.*` fields instead of module-level globals.

### `consts.py` — Shared constants
`PROFILE_TYPES`, `LAN_STATES`, `PROTOCOLS`, `ADBLOCK_*` — used across modules to avoid magic strings.

### `mcp_server/` — MCP server for Claude AI integration
Exposes the Flint VPN Manager REST API as 52 MCP tools so a Claude session with no project context can manage the local network. Uses `FastMCP` (from the `mcp` SDK) with stdio transport. The server is a thin HTTP client that calls `localhost:5000` — no direct service imports. Tool modules: session, groups, tunnels, servers, devices, settings, logs, plus each module's `adapters/inbound/mcp_tools.py` (activity, vpn_bypass, lan_access, dns_filtering, split_vpn).

---

## `router/` — Router Communication

### `modules/vpn_routing/adapters/outbound/router_api.py` — SSH transport + facade hub
SSH transport (Paramiko + key auth, connect/exec/write_file/read_file) plus lazy-loaded properties for two layers: **tool layer** (`uci`, `ipset_tool`, `iptables`, `iproute`, `service_ctl`) and **feature layer** (`policy`, `tunnel`, `firewall`, `devices`, `wireguard`, `openvpn`, `proton_wg`, `lan_access` → the lan_access module's adapter). ~270 lines — pure hub, no business logic.

### `modules/vpn_routing/adapters/outbound/router_types.py` — TypedDicts for router data
`WgRouterInfo`, `OvpnRouterInfo`, `ProtonWgRouterInfo`, `TunnelStatus`, `DhcpLease`, `FlintVpnRule`. Provides IDE autocompletion and type safety for the dicts returned by facades.

### `shared/router/coordination/tunnel_ids.py` — Shared tunnel ID allocator (aliased as `shared/router/coordination/tunnel_ids.py`)
`next_tunnel_id(ssh)` scans route_policy, ipsets, and proton-wg `.env` files to find the next unused ID (300-399). Used by RouterWireguard, RouterOpenvpn, and RouterProtonWG.

### `modules/vpn_routing/adapters/outbound/ipset_ops.py` — Centralized proton-wg ipset operations
All proton-wg MAC-based ipset mutations: `ensure_mac_set()`, `add_mac()`, `list_members()`, `ensure_and_add()`. Also owns `reconcile_proton_wg_members()` (lightweight re-add after vpn-client restart) and `reconcile_proton_wg_full()` (full ipset creation + member population + mangle rule rebuild on app unlock). Delegates to `router.ipset_tool` for actual ipset commands.

### `modules/vpn_routing/adapters/outbound/noint_sync.py` — NoInternet WAN block enforcement
Manages the `fvpn_noint_ips` ipset + firewall rule that blocks WAN access for NoInternet groups. Key functions: `sync_noint_to_router()`, `wipe_noint()`. Uses `router.ipset_tool` and `router.uci` for commands.

### `router/tools/` — Low-level CLI tool wrappers

Package of typed wrappers around the router's CLI tools. Each class takes an SSH executor and produces properly quoted, idempotent shell commands.

- **`uci.py`** — `Uci` class: get/set/delete/commit/show/batch/add_list/del_list/reorder/rename + `parse_show()` for output parsing, `batch_set()` for atomic multi-field ops, `batch_sections()` for structured batch creation, `ensure_firewall_include()` for idempotent script registration. All values are properly escaped via `_quote()`.
- **`ipset.py`** — `Ipset` class: create/add/remove/members/flush/destroy/list_names/membership_batch. Consistent `-exist` flags and `2>/dev/null || true` error suppression.
- **`iptables.py`** — `Iptables` class: ensure_chain/flush_chain/delete_chain/append/insert_if_absent/remove_rule/list_rules. Encapsulates the `-C || -I` idempotent insertion pattern.
- **`iproute.py`** — `Iproute` class: link_exists/link_delete/link_set_up/addr_add/route_add/route_add_blackhole/route_flush_table/rule_add/rule_del/neigh_show.
- **`service_ctl.py`** — `ServiceCtl` class: reload/restart/start/stop/enable/disable + wifi_reload/wifi_up/wifi_down.
- **`wg_show.py`** — `parse_handshake_age()` and `parse_transfer()`. Shared WireGuard stats parsing used by both RouterTunnel and RouterProtonWG.

### `router/facades/` — Feature facades

One facade per router subsystem. Each receives its tool dependencies via constructor injection.

- **`policy.py`** — `RouterPolicy(uci, ssh)`: Route policy rules (`get_flint_vpn_rules`, `reorder_vpn_rules`, `heal_anonymous_rule_section`), kill switch (`set/get_kill_switch`), profile naming (`get_profile_name`, `rename_profile`), MAC token parsing (`from_mac_tokens`), active interfaces.
- **`tunnel.py`** — `RouterTunnel(uci, service_ctl, ssh)`: `bring_tunnel_up/down` (enables/disables route policy rule + vpn-client restart), `get_rule_interface`, `get_tunnel_status/health` (green/amber/red/connecting based on WG handshake age or OVPN interface state).
- **`firewall.py`** — `RouterFirewall(uci, ipset, service_ctl, ssh)`: `fvpn_uci_apply` (UCI batch + firewall reload), `fvpn_ipset_membership/create/destroy`, `setup_mdns_for_networks` (avahi reflector + allow-interfaces + per-zone mDNS firewall rules for cross-network device discovery).
- **`devices.py`** — `RouterDevices(uci, ipset, iproute, service_ctl, policy, ssh)`: device-to-VPN assignment (`set_device_vpn`, `remove_device_from_vpn/all_vpn`, `sync_kernel_dns_marks`). Discovery reads (`get_dhcp_leases`, `get_arp_entries`, `get_client_details`) delegate to the devices module's `RouterDeviceInventory` (`modules/devices/adapters/outbound/router_devices.py`), which also owns static leases, NDP and gl-client labels.
- **`wireguard.py`** — `RouterWireguard(uci, service_ctl, alloc_tunnel_id, ssh)`: Kernel WG peer creation (`upload_wireguard_config`), live hot-swap via `wg set` (`update_wireguard_peer_live`), deletion. Peer IDs: 9001-9050.
- **`openvpn.py`** — `RouterOpenvpn(uci, service_ctl, alloc_tunnel_id, ssh)`: OVPN client config management, `.ovpn` + auth file writing, route policy rules. Client IDs: 9051-9099.
- **`proton_wg.py`** — `RouterProtonWG(uci, ipset, iptables, iproute, service_ctl, alloc_tunnel_id, ssh)`: Full proton-wg lifecycle: process start/stop, interface creation, iproute2 routing, firewall zones, iptables mangle rules, init.d boot persistence. 4 slots (protonwg0-3). Per-tunnel dnsmasq for DNS isolation (`_start_proton_wg_dnsmasq`/`_stop_proton_wg_dnsmasq`): creates dnsmasq config, conf-dir, resolv-file, CT zone rules, and DNS REDIRECT to match the firmware's per-tunnel DNS mechanism. DNS port formula: `2000 + (mark >> 12) * 100 + 53`. Also `update_config_live()` (zero-flicker server switch) and `update_tunnel_env()` (tunnel ID healing).
- **`adblock`** (now `modules/dns_filtering/adapters/outbound/router_adblock.py`) — `RouterAdblock(uci, ipset, iptables, service_ctl, ssh, ip6tables=None)`: Injects `addn-hosts` blocklist directives into per-tunnel dnsmasq conf-dirs (`/tmp/dnsmasq.d.<iface>/`). Each VPN tunnel's dnsmasq picks up the blocklist via its conf-dir; no-VPN uses the main dnsmasq at `/tmp/dnsmasq.d/`. `sync_adblock(ifaces)` manages snippet injection/removal and persists interface list for firewall-reload recovery. Includes one-time legacy cleanup (`_cleanup_old_redirect_infra`) for migration from the old separate-dnsmasq + ipset + iptables REDIRECT approach. Safety: snippets only injected when the blocklist file has content.
- **`lan_access`** (now `modules/lan_access/adapters/outbound/router_lan_access.py`; `RouterAPI.lan_access` still returns it) — `RouterLanAccess(uci, iptables, service_ctl, ssh)`: Network discovery from UCI wireless/network/firewall, zone forwarding rules, AP isolation, per-device iptables exceptions, network creation/deletion (with MediaTek WiFi driver reload).

---

## `services/` — Business Logic

### `modules/vpn_routing/application/vpn_service.py` — Top-level orchestrator facade
Thin facade (~276 lines) that composes `ProfileService`, `DeviceService` (assignment), `IpsetOps`, `SmartProtocolManager`, and `profile_list_builder` into a unified interface. Owns tunnel control (`connect_profile`, `disconnect_profile`), smart protocol management, cross-cutting sync operations (`sync_adblock_to_router` → publishes `GroupChanged`, handled by the dns_filtering module; `sync_noint_to_router`, ipset reconciliation), and device delegation. All callers (routes, CLI, background threads) use `VPNService` as the single entry point. No Flask dependency.

### `modules/vpn_routing/application/profile_service.py` — Profile CRUD and mutations
`ProfileService` handles profile lifecycle: `create_profile`, `update_profile`, `delete_profile`, `change_type`, `switch_server`, `change_protocol`, `reorder_profiles`, `set_guest_profile`. Uses callbacks for cross-cutting concerns (`cancel_smart_fn`, `sync_noint_fn`, `sync_adblock_fn`) following the same pattern as `DeviceService.assign_device()`. Includes DRY helper methods: `_acquire_lock`, `_create_tunnel`, `_teardown_tunnel`, `_reassign_devices`, `_persist_tunnel_update`, `_sync_lan_state`.

### `modules/vpn_routing/application/profile_list_builder.py` — Profile list query
Standalone `build_profile_list()` function that merges three data sources (router route_policy rules, local profile_store metadata, live Proton server data) into the canonical profile list for `/api/profiles`. Read-only — no mutation side-effects. Self-heals anonymous `@rule[N]` sections and detects ghost/orphan profiles.

### `modules/vpn_routing/application/backup_service.py` — Profile store backup/restore
`backup_local_state_to_router()` pushes `profile_store.json` to the router wrapped in a `_meta` envelope (timestamp, fingerprint, format version). `check_and_auto_restore()` restores from the router backup on unlock if newer. Silent disaster recovery.

### `modules/vpn_routing/application/assignment_service.py` — Device → group assignment
`DeviceService` resolves (`resolve_assignments`) and writes (`assign_device`) device → group assignments. Listing, labels and reserved IPs live in `modules/devices` (see its `CLAUDE.md`). Assignment logic branches by protocol: kernel WG/OVPN → `router.devices.set_device_vpn()`, proton-wg → `IpsetOps.ensure_and_add()` + local store, non-VPN → local store only.

---

## `proton_vpn/` — ProtonVPN Integration

### `modules/vpn_routing/adapters/outbound/proton_api.py` — ProtonVPN wrapper
Thin synchronous wrapper around `proton-vpn-api-core`. Login (with 2FA), server list, WG/OVPN config generation. WireGuard configs use **persistent-mode certificates** (365-day validity). Each VPN profile gets its own Ed25519 key pair. All VPN options (NetShield, Moderate NAT, NAT-PMP, VPN Accelerator) work with both WireGuard (certificate features) and OpenVPN (username suffixes). See [proton-api-gotchas.md](proton-api-gotchas.md).

### `modules/vpn_routing/domain/server_selection.py` — Server scoring and selection
Pure functions. Ranking: Proton `score` (lower = better) → blacklist filter → favourite boost (30% tolerance) → latency tiebreaker (15% similarity). Key functions: `resolve_scope_to_server()`, `find_better_server()`.

### `modules/vpn_routing/adapters/outbound/latency_probe.py` — TCP latency measurement
**Probes always run from the router via SSH** (never locally — host may be behind VPN). Uses `curl -w "%{time_connect}"` because BusyBox `nc` lacks `-z`/`-w`.

---

## `vpn/` — Protocol Logic

### `modules/vpn_routing/application/tunnel_strategy.py` — Protocol-specific tunnel operations
Strategy pattern for tunnel create/delete/connect/disconnect/switch across the three protocol families (kernel WG, proton-wg, OpenVPN). Three concrete strategies implement a shared `TunnelStrategy` ABC; callers obtain the right one via `get_strategy(vpn_protocol)`. See [tunnel-strategy-internals.md](tunnel-strategy-internals.md).

### `modules/vpn_routing/application/smart_protocol.py` — Automatic protocol fallback
`SmartProtocolManager` handles non-blocking protocol fallback when a VPN tunnel doesn't connect within 45s. Cycles through WG UDP → WG TCP → WG TLS → OVPN UDP → OVPN TCP. See [smart-protocol.md](smart-protocol.md).

### `modules/vpn_routing/application/protocol_limits.py` — Protocol slot enforcement
`MAX_WG_GROUPS=5`, `MAX_OVPN_GROUPS=5`, `MAX_PWG_GROUPS=4`. Two entry points: `check_protocol_slot()` (returns bool) and `require_protocol_slot()` (raises `LimitExceededError`).

### `modules/vpn_routing/application/profile_healer.py` — Startup self-healing
`ProfileHealer.heal_duplicate_tunnel_ids()` detects proton-wg profiles that share a `tunnel_id` and allocates fresh IDs. Called during `build_profile_list`.

### `modules/vpn_routing/domain/profile_keys.py` — Profile ↔ router key-matching
`local_router_key()` and `router_rule_key()` produce stable `(vpn_protocol, peer_id|client_id)` tuples for matching local profiles to router rules.

---

## `persistence/` — Local Storage

### `shared/persistence/profile_store.py` — Local JSON persistence
Atomic JSON read/write for the slim local store (UI metadata + non-VPN assignments). WireGuard VPN profiles additionally store `wg_key` and `cert_expiry`.

### `shared/persistence/secrets_manager.py` — Encrypted credentials
Fernet (AES-128-CBC + HMAC-SHA256) with PBKDF2 key derivation. Stores ProtonVPN and router credentials in `secrets.enc`.

---

## `background/` — Daemon Threads

### `modules/vpn_routing/adapters/inbound/auto_optimizer.py` — Background server switcher
Daemon thread, `_poll_loop` every 60s. Four jobs: (1) server data refresh (~15min loads, ~3h full list), (2) server optimization (daily, `MIN_DWELL_HOURS=6` cooldown), (3) cert renewal (daily, within 30 days of expiry), (4) blocklist update (daily).

### `modules/vpn_routing/adapters/inbound/device_tracker.py` — New-device auto-assigner
Polls DHCP leases every 30s. Auto-assigns newly-discovered MACs to the guest profile. Maintains in-memory `_known_macs` set and `noint_stale` flag for IP-change detection.
