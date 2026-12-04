# Backend Package Structure

The backend is a **modular monolith** ([ADR 0001](../adr/0001-modular-monolith-hexagonal.md)):
one Flask process, one package per business area (`modules/<name>/`, hexagonal
inside) on top of a shared kernel (`shared/`) that holds the technical
plumbing. Rules live next to the code — read them before adding anything:

- [backend/modules/CLAUDE.md](../../backend/modules/CLAUDE.md) — module layout, rules, how to add a module
- [backend/shared/CLAUDE.md](../../backend/shared/CLAUDE.md) — transport, coordinators, router shell rules, fwmark map
- `backend/modules/<name>/CLAUDE.md` — per-module rules (summarised in [backend-modules.md](backend-modules.md))

## Directory Layout

```
backend/
├── app.py                 # entry point: app = bootstrap.create_app(); starts SOPS auto-unlock
├── bootstrap.py           # composition root: logging, build_modules(), create_app(), start_sops_auto_unlock()
├── consts.py              # cross-cutting constants (protocols, profile types, health states, MTUs)
│
├── shared/                # shared kernel — no business rules, imports no module
│   ├── module.py          # Module protocol + UnlockContext(router, secrets)
│   ├── events.py          # in-process EventBus (`bus`) + event dataclasses
│   ├── jobs.py            # BackgroundJob (interval daemon thread)
│   ├── persistence/       # config_store (ConfigStore), profile_store, secrets_manager, sops_store
│   └── router/
│       ├── ssh.py         # RouterSsh: exec / exec_bytes / read_file / write_file / write_bytes
│       ├── guard.py       # CommandGuard: refuses network restart, firewall restart, rtp2.sh, ifup, conntrack -D …
│       ├── hub.py         # RouterHub(RouterSsh): + lazy tools (uci, ipset_tool, iptables, ip6tables, iproute, service_ctl)
│       ├── tools/         # uci, ipset, iptables, iproute, service_ctl, wg_show, files, procd
│       └── coordination/  # one owner per shared router resource: uci_lock, tunnel_ids, dnsmasq,
│                          #   ipv6_forward, chain_order, firewall_reload
│
├── modules/               # bounded contexts (system, devices, vpn_routing, lan_access,
│   │                      #   dns_filtering, vpn_bypass, split_vpn, activity)
│   └── <name>/
│       ├── module.py      # PUBLIC API + wiring (the only thing other code imports)
│       ├── domain/        # pure rules + value objects (stdlib only, no I/O)
│       ├── application/   # use cases + ports.py (Protocols for everything outside)
│       ├── adapters/
│       │   ├── inbound/   # http*.py (Flask blueprint factories), mcp_*.py (MCP tools), jobs
│       │   └── outbound/  # router_*.py, config/DB repositories, peers.py, external services
│       └── CLAUDE.md      # module-specific rules
│
└── mcp_server/            # separate MCP process (FastMCP, stdio)
    ├── server.py          # registers every module's adapters/inbound/mcp_tools.register(mcp, api)
    └── api_client.py      # HTTP client for the Flask REST API (localhost:5000)
```

`vpn_routing` is the largest module and splits its inbound adapters by
concern (`http_profiles.py`, `http_assignments.py`, `http_server_prefs.py`,
`http_stream.py`, `mcp_groups.py`, `mcp_tunnels.py`, …); its background jobs
(`auto_optimizer.py`, `device_tracker.py`) are inbound adapters too. Other
modules use a single `http.py` / `mcp_tools.py` and start their jobs from
`module.py` with `shared.jobs.BackgroundJob`.

Runtime data: `backend/config.json` (via `shared/persistence/config_store.py`),
`backend/profile_store.json`, `backend/secrets.enc`, `backend/data/`
(activity DuckDB + classifier/GeoIP files) — all gitignored.

## Dependency Rules (`.importlinter`)

Enforced by `tests/architecture/test_import_contracts.py` (runs `lint-imports`
with `PYTHONPATH=backend`; it also fails if a module is missing from the
`module-layers` containers). Five contracts:

| Contract | Type | Rule |
|---|---|---|
| `shared-is-a-leaf` | forbidden | `shared` imports neither `modules` nor `mcp_server` |
| `module-public-api` | independence | `modules.*` never import each other — peers are wired as callables in `bootstrap.py` |
| `mcp-tools-only` | forbidden | `mcp_server` must not import any module's `domain`, `application`, `adapters.outbound` or `module` (only `adapters.inbound.mcp_*`) |
| `module-layers` | layers | inside each module: `module` → `adapters` → `application` → `domain` (dependencies point inward) |
| `domain-is-pure` | forbidden | `modules.*.domain` imports no `shared.router`, `shared.jobs` or `shared.persistence` |

`app.py`, `bootstrap.py` and `consts.py` are single-file modules outside the
root packages: `bootstrap.py` may import anything, `consts.py` is importable
from everywhere (it has no dependencies).

A second architecture test, `tests/architecture/test_router_hub_usage.py`,
checks that every `ctx.router.<attr>` a `module.py` reads at unlock exists on
the real `RouterAPI` — module tests use `MagicMock()` routers that accept any
attribute, so a removed hub accessor would otherwise only fail live.

## Composition Root and Lifecycle

`bootstrap.py` is the only place that knows every module:

- `build_modules()` constructs each module and wires peers (below). The list
  order is the **unlock order**: `devices` → `vpn_routing` → `lan_access` →
  `dns_filtering` → `vpn_bypass` → `split_vpn` → `activity`. `system` is built
  last and receives that list as `Modules([...])` (its `ModuleLifecycle` port).
- `create_app()` configures logging (`logs/app.log`, `error.log`,
  `access.log`), registers every module's `blueprint()`, stores the modules
  in `app.extensions["fvpn"]`, and serves `static/index.html` at `/`.
- `start_sops_auto_unlock(app)` (called from `app.py`'s `__main__` only) runs
  `SessionService.auto_unlock()` once in a background thread; it never raises.

Unlock (`POST /api/unlock` or auto-unlock) → `modules/system/application/session.py`
`SessionService` decrypts the secrets, builds the session's `RouterAPI` with
the `RouterFactory` (`modules.vpn_routing.module.build_router`), and calls
`Modules.unlock(router, secrets)`, which runs each module's
`on_unlock(UnlockContext(router, secrets))` in order. A module that raises is
logged and skipped — it never blocks the others or the login.

Why the order matters:

- `devices` first — VPN routing's device tracker reads DHCP leases from it.
- `vpn_routing` second — it **restores `profile_store.json` from the router
  backup** (`check_and_auto_restore`) before anything reads the store, then
  registers the save-callback that pushes every save back to the router,
  runs the first tracker poll, IPv6 leak protection, chain order, NoInternet
  sync, proton-wg ipset reconciliation and starts the auto-optimizer.
- `lan_access` re-applies device exceptions on every unlock (the
  priority-50 LAN ip rules must exist even with zero exceptions).

Lock calls every `on_lock()` (stop jobs, drop the session service). A router
IP change is lock → drop the old `RouterAPI` → re-unlock with the cached
secrets (`SessionService.restart_for_new_router`). While locked, a module's
`service()` returns `None` and its routes answer 401.

## How Modules Talk

**Synchronous lookups — lazy peer callables.** A module that needs another
module's data declares a port in its `application/ports.py` and implements
it in `adapters/outbound/peers.py` over a callable injected by
`build_modules()`:

```python
vpn = VpnRoutingModule(devices_service=lambda: devices.service(),
                       lan_service=lambda: lan.service())
devices = DevicesModule(lan_service=lambda: lan.service(),
                        assignments=vpn.device_assignments)
```

The callables are lazy because the peer may unlock later and is `None` while
locked — adapters must treat `None` as "nothing there". Public lookups other
modules use: `VpnRoutingModule.groups()`, `groups_by_id()`, `group_ipsets()`,
`dnsmasq_ifaces()`, `device_assignments()`; `DevicesModule.service()`;
`LanAccessModule.service()`.

**Reactions — events.** A module publishes a fact on `shared.events.bus`;
interested modules subscribed in their constructor. Handlers run
synchronously in the publisher's thread; a failing handler is logged and
never fails the publisher.

| Event | Published by | Consumed by |
|---|---|---|
| `GroupDeleted(group_id)` | vpn_routing (`http_profiles.py`, after delete) | devices (cache), vpn_bypass (drop scope), split_vpn (drop group) |
| `GroupChanged(group_id=None)` | vpn_routing (`VPNService.sync_adblock_to_router`) | dns_filtering (`sync` → re-target dnsmasq) |
| `AssignmentChanged(mac, group_id)` | vpn_routing (`http_assignments.py`) | devices (cache), split_vpn (refresh device sets) |
| `NetworksChanged()` | lan_access (subnet list changed) | — (no subscriber yet) |
| `SettingsChanged(changes)` | system (`SettingsService`) | vpn_routing (alternative routing, global IPv6) |
| `DevicesChanged()` | — (defined, not published yet) | — |

Never call another module from a route handler to "also tell" it — publish
an event or go through a port.

## Router Access: `RouterHub` vs `RouterAPI`

- `shared/router/hub.py` — `RouterHub(RouterSsh)`: transport + lazily-built
  generic tools (`uci`, `ipset_tool`, `iptables`, `ip6tables`, `iproute`,
  `service_ctl`) and `get_router_fingerprint()`. This is the contract every
  module relies on through `UnlockContext.router`.
- `modules/vpn_routing/adapters/outbound/router_api.py` — `RouterAPI(RouterHub)`
  adds VPN routing's facades (`policy`, `tunnel`, `firewall`, `devices`,
  `wireguard`, `openvpn`, `proton_wg`, `ipset_ops`, `noint`). It is the
  object actually passed at runtime, but **other modules must use only the
  hub part** — each builds its own router adapter from the hub's tools in
  `module.py` (`build_router_adapter(router)`).

Details, constructor signatures and testing patterns:
[router-layer-internals.md](router-layer-internals.md).

## Import Conventions

```python
# Shared kernel
from shared.router.tools.uci import Uci
from shared.router.coordination import DnsmasqInstances
from shared.router.coordination.tunnel_ids import next_tunnel_id
from shared.events import bus, GroupDeleted
from shared.jobs import BackgroundJob
from shared.module import UnlockContext
import shared.persistence.profile_store as ps
import shared.persistence.secrets_manager as sm

# Inside a module: absolute imports of its own layers
from modules.vpn_routing.application.tunnel_strategy import get_strategy
from modules.vpn_routing.domain.server_selection import find_better_server

# From outside a module (bootstrap, tests of wiring): only module.py
from modules.lan_access.module import LanAccessModule

# Constants (anywhere)
from consts import PROTO_WIREGUARD, HEALTH_GREEN
```

## Where to Put New Code

| You're adding... | Put it in... |
|---|---|
| A new feature area with its own data, rules or router artifacts | a new `modules/<name>/` — follow "Adding a module" in [backend/modules/CLAUDE.md](../../backend/modules/CLAUDE.md) (bootstrap + `.importlinter` + nested `CLAUDE.md` + internals doc) |
| A pure rule / validation / calculation | `modules/<name>/domain/` |
| A use case (orchestrates ports) | `modules/<name>/application/` (+ a Protocol in `ports.py` if it needs something new from outside) |
| A REST endpoint | the owning module's `adapters/inbound/http*.py` blueprint factory |
| An MCP tool | the owning module's `adapters/inbound/mcp_*.py` (registered from its `mcp_tools.py`) |
| A background job | `shared.jobs.BackgroundJob` started/stopped in the module's `on_unlock`/`on_lock` |
| Router commands for one feature | the owning module's `adapters/outbound/router_<x>.py`, built from hub tools |
| Data another module owns | a port + `adapters/outbound/peers.py` over the peer's `module.py` API, wired in `bootstrap.build_modules()` |
| A reaction to another module's change | subscribe to a `shared/events.py` event in your `module.py` (add the event there if new) |
| A router resource several modules touch (dnsmasq, firewall reload, UCI commit, chain heads, tunnel IDs, IPv6 forward) | `shared/router/coordination/` |
| A new router CLI tool wrapper | `shared/router/tools/` (+ a lazy property on `RouterHub` if modules need it) |
| A new VPN protocol | `modules/vpn_routing/application/tunnel_strategy.py` + a `router_<proto>.py` facade wired into `RouterAPI` — see [tunnel-strategy-internals.md](tunnel-strategy-internals.md) |
| A ProtonVPN API feature | `modules/vpn_routing/adapters/outbound/proton_api.py` |
| A new `config.json` section | a module `config_store.py` adapter over `shared.persistence.config_store` (`ConfigSection` / `mutate`) — never write the file directly |
| A cross-module constant | `consts.py` |

## Testing Structure

Tests mirror the modules:

```
tests/
├── architecture/            # import contracts + router-hub accessor check
├── conftest.py              # shared fixtures (tmp_data_dir, …)
├── router_fakes.py          # mock ssh/uci/ipset/iptables/iproute/service_ctl fixtures
├── test_app.py              # app-level REST endpoint tests (Flask test client, mocked router/Proton)
├── test_shared/             # RouterSsh, CommandGuard, coordinators, jobs, persistence
│   └── tools/               # tool-layer unit tests (+ test_integration.py, live router)
├── test_system/             # session, http
├── test_devices/            # domain, service, router adapter, http, module
├── test_vpn_routing/        # services, strategies, smart protocol, server selection, jobs, RouterAPI
│   ├── router_adapters/     # facade tests (policy, tunnel, firewall, devices, wireguard, openvpn, proton_wg)
│   └── http/                # blueprint tests (profiles, assignments, server prefs)
├── test_lan_access/  test_dns_filtering/  test_vpn_bypass/
├── test_split_vpn/          # + runtime artifacts, totp, mcp tools
└── test_activity/           # domain, application (in-memory fakes), adapters, module
```

Per module: domain + use cases against in-memory fakes of the ports, router
adapters against a recording fake SSH, one route test per endpoint.

Tests marked `@pytest.mark.integration` require a live router (they create
WG peers and restart vpn-client) and are excluded by `pytest.ini`
(`-m "not integration"`). Run them only on purpose with `pytest -m integration`.
