# modules/system — the app shell

Session lifecycle (first-time setup, unlock, lock, router change, SOPS
auto-unlock), general settings, Proton/master-password credentials, and the
log viewer. It owns no router feature: it **drives** the other modules'
`on_unlock`/`on_lock` through the `ModuleLifecycle` port, which the
composition root (`bootstrap.py`) fills with `Modules([...])` in unlock order.

## Shape

- `domain/rules.py` — pure: setup fields, master-password rule (≥ 4 chars),
  safe log names, default router IP.
- `application/session.py` — `SessionService`: one RLock around
  setup / unlock / lock / `restart_for_new_router` / `auto_unlock`. Holds the
  decrypted secrets and the `RouterAPI` hub (built lazily by the
  `RouterFactory` from config.json `router_ip` + the SSH key).
- `application/settings.py` — `SettingsService`: saves config.json, restarts
  the session when `router_ip` changes, then publishes `SettingsChanged` with
  the changed keys. Modules react (vpn_routing: alternative routing, global
  IPv6) — settings never call another module directly.
- `application/logs.py` — list / tail / clear of `logs/*.log`.
- `adapters/outbound/secret_store.py` — `SecretsManagerStore` over
  `shared/persistence/secrets_manager.py`; `sops_master_password` for
  auto-unlock (`docs/sops-secrets.md`).
- `adapters/inbound/http.py` — `/api/status`, `/api/setup`, `/api/unlock`,
  `/api/lock`, `/api/settings*`, `/api/logs*`. MCP tools in `mcp_*.py`.

## Rules

- Unlock order matters and lives in `bootstrap.build_modules()`: devices,
  then vpn_routing (restores the profile store from the router backup before
  anyone reads it), then the rest. `Modules` isolates failures — one module
  failing to unlock must never block the others or the login.
- A router-IP change is lock → reconfigure → re-unlock with the cached
  secrets. Never keep the old `RouterAPI` around.
- Secrets (master password, Proton/VPN credentials) never reach logs or
  responses. `/api/settings` returns config only.
- Auto-unlock runs once in a background thread at boot
  (`bootstrap.start_sops_auto_unlock`) and must never raise: the host
  network may not be up yet (WSL), and modules then unlock with an
  unreachable router — each one's `on_unlock` tolerates that.
