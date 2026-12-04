# Backend Modules

One section per bounded-context module (`backend/modules/<name>/`) plus the
shared kernel. For package layout, import contracts, the composition root
and how modules talk, see [backend-structure.md](backend-structure.md). Each
module's rules live in its own `CLAUDE.md` (linked below) — this page is the
map, not a copy of those rules.

Every module implements the `shared.module.Module` protocol in `module.py`:
`name`, `blueprint()`, `on_unlock(ctx: UnlockContext)`, `on_lock()`. Most
also expose `service()` — the unlocked session's application service, or
`None` while locked. Paths below are relative to `backend/modules/<name>/`.

## Top level

- **`backend/app.py`** — entry point: `app = bootstrap.create_app()`; under
  `__main__` starts SOPS auto-unlock and `app.run(:5000)`.
- **`backend/bootstrap.py`** — composition root: `configure_logging()`,
  `build_modules()` (constructs and wires every module, defines unlock
  order), `create_app()`, `start_sops_auto_unlock()`.
- **`backend/consts.py`** — profile types (`PROFILE_TYPE_*`), protocols (`PROTO_*`), health states (`HEALTH_*`),
  `PROTO_DEFAULT_MTU` — importable from anywhere.
- **`backend/mcp_server/`** — a separate stdio process (FastMCP).
  `server.py` registers each module's `adapters/inbound/mcp_tools.register(mcp, api)`;
  `api_client.py` (`FlintAPI`) calls the REST API on `localhost:5000`. It
  never imports services (`.importlinter` `mcp-tools-only`). Tool catalog:
  [../mcp-server.md](../mcp-server.md).

---

## `system` — the app shell

Rules: [backend/modules/system/CLAUDE.md](../../backend/modules/system/CLAUDE.md)

Owns setup, unlock/lock, router change, SOPS auto-unlock, general settings,
Proton/master-password credentials and the log viewer. Owns no router
feature — it **drives** every other module's `on_unlock`/`on_lock` through
the `ModuleLifecycle` port (`module.Modules`, filled by `bootstrap.py` in
unlock order; one module failing never blocks the others).

| File | What |
|---|---|
| `domain/rules.py` | setup fields, master-password rule, safe log names, default router IP |
| `application/session.py` | `SessionService` — one RLock around `setup` / `unlock` / `lock` / `restart_for_new_router` / `auto_unlock`; holds the decrypted secrets and the session's `RouterAPI` (built lazily by the `RouterFactory`) |
| `application/settings.py` | `SettingsService` — saves `config.json`, restarts the session on `router_ip` change, publishes `SettingsChanged` |
| `application/logs.py` | `LogsService` — list / tail / clear `logs/*.log` |
| `adapters/outbound/secret_store.py` | `SecretsManagerStore` over `shared/persistence/secrets_manager.py`; `sops_master_password` |
| `adapters/outbound/log_files.py` | `DirLogFiles` |
| `adapters/inbound/http.py` | `/api/status`, `/api/setup`, `/api/unlock`, `/api/lock`, `/api/settings*`, `/api/logs*` |
| `adapters/inbound/mcp_session.py`, `mcp_settings.py`, `mcp_logs.py` | MCP tools (`mcp_tools.py` registers them) |

- **Public API**: `SystemModule.session()` → `SessionService` (used by
  `bootstrap.start_sops_auto_unlock`).
- **Events**: publishes `SettingsChanged(changes)`.

## `devices` — live device list, labels, reserved IPs

Rules: [backend/modules/devices/CLAUDE.md](../../backend/modules/devices/CLAUDE.md)

Who is on the LAN, read live from the router (never cached on disk).
Assigning a device to a group is **vpn_routing**, not this module.

| File | What |
|---|---|
| `domain/devices.py` | `compose(...)` — merges leases, gl-clients, NDP, static leases, assignments and the IP → network map into one record per MAC; MAC/IPv4 validation |
| `application/service.py` | `DevicesService` — `list_devices` (5s cache), `set_label`, `reserve_ip`, `release_ip`, raw reads `get_dhcp_leases` / `get_client_details` / `get_arp_entries` |
| `adapters/outbound/router_devices.py` | `RouterDeviceInventory(uci, iproute, service_ctl, ssh)` — leases, gl-clients + ARP + iwinfo, NDP, `fvpn_<mac>` static leases, gl-client alias/class labels |
| `adapters/outbound/peers.py` | `LanNetworks` → lan_access service |
| `adapters/inbound/http.py`, `mcp_tools.py` | device list / label / reserved-IP endpoints and tools |

- **Public API**: `DevicesModule.service()` → `DevicesService` (read by
  vpn_routing's tracker and SSE stream, lan_access, activity);
  `build_router_adapter(router)`.
- **Peers in**: `assignments=vpn.device_assignments`, `lan_service`.
- **Events**: consumes `AssignmentChanged`, `GroupDeleted` (cache invalidation).

## `vpn_routing` — groups, tunnels, device → group assignment

Rules: [backend/modules/vpn_routing/CLAUDE.md](../../backend/modules/vpn_routing/CLAUDE.md).
Deep-dives: [tunnel-strategy-internals.md](tunnel-strategy-internals.md),
[proton-wg-internals.md](proton-wg-internals.md),
[smart-protocol.md](smart-protocol.md),
[server-switch-internals.md](server-switch-internals.md),
[source-of-truth.md](source-of-truth.md),
[router-layer-internals.md](router-layer-internals.md),
[proton-api-gotchas.md](proton-api-gotchas.md).

Groups (VPN / NoVPN / NoInternet), ProtonVPN tunnels (kernel WireGuard,
OpenVPN, proton-wg TCP/TLS), device assignment, server selection, the
profile store and its router backup, the SSE stream. Owns the `RouterAPI`
hub class.

| File | What |
|---|---|
| `domain/profile_keys.py` | stable `(vpn_protocol, peer_id\|client_id\|tunnel_name)` keys matching local profiles to router rules |
| `domain/server_selection.py` | pure scoring: Proton `score` → scope filter → blacklist → favourite boost (30%) → latency tiebreaker (15%); `resolve_scope_to_server`, `find_better_server`, `filter_servers_by_scope` |
| `domain/naming.py` | `pwg_mac_*` ipset prefix (`PWG_IPSET_PREFIX`) |
| `application/vpn_service.py` | `VPNService` — the facade routes and jobs use: composes `ProfileService`, `AssignmentService`, `SmartProtocolManager`; tunnel connect/disconnect, NoInternet sync, proton-wg ipset reconciliation, `sync_adblock_to_router` (→ `GroupChanged`) |
| `application/profile_service.py` | `ProfileService` — create / update / delete / `change_type` / `switch_server` / `change_protocol` / reorder / guest |
| `application/assignment_service.py` | `AssignmentService` — `resolve_assignments`, `assign_device`; kernel WG/OVPN → `router.devices`, proton-wg → `router.ipset_ops` + local store, non-VPN → local store |
| `application/tunnel_strategy.py` | one strategy per protocol family (`get_strategy`) |
| `application/smart_protocol.py` | `SmartProtocolManager` — WG UDP → TCP → TLS → OVPN UDP → TCP fallback (45s per attempt) |
| `application/protocol_limits.py` | max 5 WG, 5 OVPN, 4 proton-wg; `check_protocol_slot` / `require_protocol_slot` |
| `application/profile_healer.py` | heals duplicate proton-wg tunnel IDs during list build |
| `application/profile_list_builder.py` | canonical group list: router rules + local store + Proton data; self-heals anonymous `@rule[N]` |
| `application/backup_service.py` | `profile_store.json` ↔ router backup (`check_and_auto_restore`, `backup_local_state_to_router`) |
| `application/group_directory.py` | group → ipset / dnsmasq instance maps for other modules |
| `adapters/outbound/router_api.py` | `RouterAPI(RouterHub)` + facades `router_policy`, `router_tunnel`, `router_firewall`, `router_assignments` (`devices`), `router_wireguard`, `router_openvpn`, `router_proton_wg`; `ipset_ops.py`, `noint_sync.py`, `router_types.py` |
| `adapters/outbound/proton_api.py` | `ProtonAPI` over `proton-vpn-api-core` (session, servers, WG/OVPN configs, persistent certs) |
| `adapters/outbound/latency_probe.py` | TCP connect-time **from the router** (`curl -w "%{time_connect}"`), never locally |
| `adapters/inbound/http_profiles.py`, `http_assignments.py`, `http_server_prefs.py`, `http_stream.py` (+ `http_common.py` guards) | REST + SSE (`/api/stream`, 10s tick) |
| `adapters/inbound/mcp_groups.py`, `mcp_tunnels.py`, `mcp_servers.py`, `mcp_assignments.py` | MCP tools |
| `adapters/inbound/auto_optimizer.py` | 60s poll: server-data refresh (~15min loads / ~3h list), daily optimisation in the configured window (`MIN_DWELL_HOURS=6`), cert renewal within 30 days of expiry |
| `adapters/inbound/device_tracker.py` | new MACs → guest group; `noint_stale` flag on IP change (leases come from the devices module) |

- **Public API** (`VpnRoutingModule`): `service()`, `proton()`,
  `device_assignments()`, `groups()`, `groups_by_id()`, `group_ipsets()`,
  `dnsmasq_ifaces()`; module-level `build_router(host, key_filename)` (the
  `RouterFactory` system uses).
- **Peers in**: `devices_service`, `lan_service` (global IPv6 cascade).
- **Events**: publishes `GroupDeleted`, `GroupChanged`, `AssignmentChanged`;
  consumes `SettingsChanged` (alternative routing, global IPv6).

## `lan_access` — LAN networks and cross-network access

Rules: [backend/modules/lan_access/CLAUDE.md](../../backend/modules/lan_access/CLAUDE.md).
Router side: [router-features-translation.md](router-features-translation.md) (LAN sections).

Networks (SSID + bridge + fw3 zone + DHCP), zone forwardings, WiFi
isolation, per-network IPv6, per-device exceptions, mDNS reflection.

| File | What |
|---|---|
| `domain/networks.py` | access matrix, zone-id generation, subnet pick, exception validation/prune, devices in a subnet |
| `application/service.py` | `LanAccessService` — networks CRUD, `update_access_rules`, `set_isolation`, `set_ipv6` / `set_ipv6_all`, exceptions, `reapply_all` |
| `adapters/outbound/router_lan_access.py` | `RouterLanAccess` — UCI / iptables / ip-rule work; the one guarded `ifup` |
| `adapters/outbound/router_mdns.py` | `RouterMdns` — avahi reflector over the app's networks |
| `adapters/outbound/config_store.py` | `lan_access` section of `config.json` |
| `adapters/outbound/peers.py` | `ModuleDevices` → devices service |

- **Public API**: `LanAccessModule.service()` (devices, vpn_routing and
  activity read networks through it); `build_router_adapter(router)`.
- **Events**: publishes `NetworksChanged`.

## `dns_filtering` — ad/tracker blocking

Rules: [backend/modules/dns_filtering/CLAUDE.md](../../backend/modules/dns_filtering/CLAUDE.md)

Merged blocklist `/etc/fvpn/blocklist.hosts` loaded with an `addn-hosts`
snippet into the dnsmasq instance of each group with `adblock` on.

| File | What |
|---|---|
| `domain/blocklist.py` | presets, hosts parsing, merge/render, hash |
| `application/service.py` | `DnsFilteringService` — settings, `update_now`, `daily_update`, `sync`, blocked-domain search |
| `adapters/outbound/router_adblock.py` | `RouterAdblock` — conf-dir snippets, `/etc/fvpn/adblock_rules.sh` include |
| `adapters/outbound/http_fetcher.py`, `config_store.py`, `peers.py` (`AdblockTargets` over vpn_routing) | ports |

- **Public API**: `service()`, `sync()`; `build_router_adapter(router)`.
- **Peers in**: `vpn_routing=vpn` (`groups_by_id`, `dnsmasq_ifaces`).
- **Jobs**: `dns-filtering-daily`.
- **Events**: consumes `GroupChanged` → `sync()`.

## `vpn_bypass` — traffic that skips the VPN

Rules: [backend/modules/vpn_bypass/CLAUDE.md](../../backend/modules/vpn_bypass/CLAUDE.md)

| File | What |
|---|---|
| `domain/exceptions.py`, `domain/presets.py` | rule blocks, scope validation, preset resolution, dropping a deleted group |
| `application/service.py` | `VpnBypassService` — CRUD, toggle, custom presets, dnsmasq-full check/install, `reapply_all` |
| `adapters/outbound/router_vpn_bypass.py` | `FVPN_BYPASS` mangle chain (mark 0x8000), `fvpn_byp_*` ipsets, table 1008, `/etc/fvpn/vpn_bypass.sh` |
| `adapters/outbound/config_store.py`, `peers.py` (`GroupIpsets` over vpn_routing) | ports |

- **Public API**: `service()`; `build_router_adapter(router)`.
- **Events**: consumes `GroupDeleted`.

## `split_vpn` — third-party VPNs for selected destinations

Rules: [backend/modules/split_vpn/CLAUDE.md](../../backend/modules/split_vpn/CLAUDE.md).
Deep-dive: [split-vpn-internals.md](split-vpn-internals.md).

| File | What |
|---|---|
| `domain/constants.py`, `settings.py`, `vpns.py`, `totp.py` | slots/marks/tables, normalisation + config rendering, record rules, RFC 6238 |
| `application/service.py` | `SplitVpnService` — CRUD, credentials, connect/disconnect, `reapply_all`, presence monitor `check_and_reconnect`, runtime install |
| `adapters/outbound/router_split_vpn.py` | `RouterSplitVpn(uci, ssh)` — svctl script, routing, dnsmasq snippets, presence probe |
| `adapters/outbound/runtime_artifacts.py`, `secrets.py`, `dns_resolver.py`, `config_store.py`, `peers.py` (`VpnRoutingGroups`) | ports |

- **Public API**: `service()`; `build_router_adapter(router)`.
- **Jobs**: `split-vpn-monitor` (60s).
- **Events**: consumes `GroupDeleted`, `AssignmentChanged`.

## `activity` — per-device DNS / connection / usage history

Rules: [backend/modules/activity/CLAUDE.md](../../backend/modules/activity/CLAUDE.md).
Deep-dive: [activity-internals.md](activity-internals.md),
[ADR 0002](../adr/0002-activity-pull-spool.md).

| File | What |
|---|---|
| `domain/` | `dnsmasq_log`, `conntrack_log`, `chunk`, `snapshot`, `attribution`, `ingest`, `groups`, `model` — pure parsing and event-time attribution |
| `application/` | `collect.py` (pull spool → DuckDB), `capture.py` (install/uninstall router capture), `queries.py`, `enrich.py` |
| `adapters/outbound/router_log_source.py` (+ `router_scripts/`) | `RouterActivityLogSource` — `fvpn-activity` procd service, spool chunks |
| `adapters/outbound/duckdb_repository.py` | `backend/data/activity.duckdb` |
| `adapters/outbound/peer_directory.py` | devices / networks / groups from the devices, lan_access and vpn_routing peers |
| `adapters/outbound/classifiers.py`, `dbip_geolocator.py`, `site_resolver.py` | enrichment |

- **Public API**: none beyond the Module protocol (its blueprint).
- **Peers in**: `devices_service`, `lan_service`, `groups=vpn.groups`.
- **Jobs**: `activity-collect`, `activity-repair`, `activity-enrich`.

---

## Shared kernel (`backend/shared/`)

Rules: [backend/shared/CLAUDE.md](../../backend/shared/CLAUDE.md). No business
rules; never imports `modules`.

| Path | What |
|---|---|
| `module.py` | `Module` protocol, `UnlockContext(router, secrets)` |
| `events.py` | `EventBus` / `bus`; `GroupDeleted`, `GroupChanged`, `AssignmentChanged`, `DevicesChanged`, `NetworksChanged`, `SettingsChanged` |
| `jobs.py` | `BackgroundJob` (interval daemon thread) |
| `router/ssh.py`, `router/guard.py`, `router/hub.py` | `RouterSsh` transport, `CommandGuard`, `RouterHub` (transport + lazy tools) |
| `router/tools/` | `Uci`, `Ipset`, `Iptables`/`Ip6tables`, `Iproute`, `ServiceCtl`, `wg_show`, `Files`, `Procd` |
| `router/coordination/` | `uci_lock` (`uci_transaction`/`uci_atomic`), `tunnel_ids` (`next_tunnel_id`, 300–399), `dnsmasq` (`DnsmasqInstances`), `ipv6_forward`, `chain_order`, `firewall_reload` |
| `persistence/config_store.py` | `ConfigStore` — locked atomic read-modify-write of `config.json`; `ConfigSection` |
| `persistence/profile_store.py` | `profile_store.json` (groups, device assignments, display order); save callback pushes the router backup |
| `persistence/secrets_manager.py` | Fernet `secrets.enc` (PBKDF2) + the process-wide `config_store()` |
| `persistence/sops_store.py` | SOPS secrets (`secrets/*.enc.yaml`) — see [../sops-secrets.md](../sops-secrets.md) |
