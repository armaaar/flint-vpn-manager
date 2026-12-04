# backend/modules — bounded-context modules

The backend is a **modular monolith**: one package per business area, each
hexagonal inside. Decision record: `docs/adr/0001-modular-monolith-hexagonal.md`.
Shared plumbing (SSH, CLI tools, router-resource coordinators, jobs) lives in
`backend/shared/` — read `backend/shared/CLAUDE.md` before touching the router.

## Layout of a module

```
modules/<name>/
  __init__.py        # docstring only
  module.py          # PUBLIC API + wiring: the only thing other code imports
  domain/            # pure rules + value objects (stdlib only, no I/O)
  application/       # use cases + ports.py (Protocols for everything outside)
  adapters/
    inbound/         # http.py (Flask blueprint), jobs.py, mcp_tools.py
    outbound/        # router_*.py, *_repository.py, external services
  CLAUDE.md          # module-specific rules
```

## Rules (enforced by `.importlinter` → `tests/architecture`)

- Dependencies point inward: `module` → `adapters` → `application` → `domain`.
  The domain never imports Flask, paramiko, DuckDB, `shared.router` or a port
  implementation.
- Other code reaches a module only through its `module.py`. Modules talk to
  each other through those public APIs, wrapped in an outbound adapter that
  implements the caller's own port (never import another module's internals).
  Peer services are passed in by `bootstrap.build_modules()` as lazy
  callables (`lambda: lan.service()`) — see `adapters/outbound/peers.py`.
- The MCP server process imports only `modules.<name>.adapters.inbound.mcp_tools`
  (it talks to the REST API, never to services).
- Ports only at real boundaries: router, storage, external services, the
  clock, other modules. No interface for its own sake.
- **Temporary bridges** into not-yet-migrated legacy code (`services`,
  `persistence`, …) live in `adapters/outbound/legacy_*.py`, are named as
  such, and are deleted when that code becomes a module.

## Adding a module

1. Create the package as above; implement the `shared.module.Module`
   protocol in `module.py` (`name`, `blueprint()`, `on_unlock(ctx)`,
   `on_lock()`).
2. Construct it in `backend/bootstrap.py::build_modules()`.
3. Add `modules.<name>` to the `module-layers` contract `containers` in
   `.importlinter` (the architecture test fails until you do).
4. Router artifacts get a module prefix (`fvpn_<name>_*` chains/ipsets,
   `/etc/fvpn/<name>/`, `fvpn-<name>` procd service) and go through
   `shared/router/coordination` for anything shared.
5. Tests: domain + use cases against in-memory fakes of the ports; router
   adapters against a recording fake SSH; one route test per endpoint.
6. Add a nested `CLAUDE.md` and an internals doc under `docs/internals/`.

## Modules

| Module | Status |
|---|---|
| `activity` | new — per-device DNS / connection / usage history (DuckDB) |
| `vpn_bypass` | migrated — bypass exceptions + presets; reacts to `GroupDeleted` |
| `lan_access` | migrated — networks, zone rules, isolation, IPv6, device exceptions; publishes `NetworksChanged`; `RouterAPI.lan_access` returns its adapter for legacy readers |
| `dns_filtering` | migrated — blocklist settings/download/upload, daily refresh job, re-targets dnsmasq on `GroupChanged` |
| `split_vpn` | migrated — CRUD, credentials, connect, routing, auto-connect/presence monitor job; reacts to `GroupDeleted`, `AssignmentChanged` |
| `devices` | migrated — live device list (5s cache), labels, reserved IPs, raw discovery reads for peers; invalidates on `AssignmentChanged`/`GroupDeleted` |
| `vpn_routing` | migrated — groups, tunnels, assignment, server selection, profile store backup; exposes `group_directory` lookups + the `RouterAPI` hub; its HTTP routes still use `routes._helpers` until the session area moves |
