# Flint VPN Manager

A local web dashboard for managing ProtonVPN WireGuard and OpenVPN profiles on a GL.iNet Flint 2 (GL-MT6000) router. Runs on a small always-on Linux host on the LAN, serves a Svelte frontend to any device on the LAN.

## Documentation

User-facing docs live at the top of `docs/`. Implementation deep-dives live in `docs/internals/`.

**User-facing** (`docs/`):

- [docs/project-overview.md](docs/project-overview.md) — Features, architecture, environment, dependencies
- [docs/terminology.md](docs/terminology.md) — Domain glossary (Group, Device, Rule, Peer, Server Scope, etc.)
- [docs/rest-api.md](docs/rest-api.md) — All REST API endpoints
- [docs/features-and-specs.md](docs/features-and-specs.md) — Detailed user-facing feature specs
- [docs/sops-secrets.md](docs/sops-secrets.md) — SOPS-encrypted secrets: master password (auto-unlock), split VPN credentials

**Architecture**: the backend is a modular monolith — `backend/modules/<name>/` (hexagonal bounded contexts) on top of `backend/shared/` (SSH transport + command guard, CLI tools, router-resource coordinators). Read [backend/modules/CLAUDE.md](backend/modules/CLAUDE.md) and [backend/shared/CLAUDE.md](backend/shared/CLAUDE.md) before adding code; decisions live in [docs/adr/](docs/adr/). Import rules are enforced by `.importlinter` (`tests/architecture`). Modules: `system` (session, settings, logs), `devices`, `vpn_routing`, `lan_access`, `dns_filtering`, `vpn_bypass`, `split_vpn`, `activity`; `backend/bootstrap.py` wires them. Frontend UI per module lives in `frontend/src/features/<module>/`, shared UI in `frontend/src/lib/ui/`.

**Implementation internals** (`docs/internals/`) — **MUST READ before modifying these subsystems**; contain non-obvious constraints, real bugs that were hit, and design decisions that look wrong but are intentional:

- [docs/internals/backend-structure.md](docs/internals/backend-structure.md) — Package layout, dependency graph, import conventions, where to put new code
- [docs/internals/backend-modules.md](docs/internals/backend-modules.md) — Detailed module descriptions per package
- [docs/internals/frontend.md](docs/internals/frontend.md) — Svelte components, stores, API client
- [docs/internals/router-reference.md](docs/internals/router-reference.md) — Config naming, limits, tunnel lifecycle, proton-wg, MediaTek constraints
- [docs/internals/design-system.md](docs/internals/design-system.md) — Sentry-inspired design reference
- [docs/internals/design-tokens.md](docs/internals/design-tokens.md) — CSS variable token catalog
- [docs/internals/proton-wg-internals.md](docs/internals/proton-wg-internals.md) — process targeting, mangle ordering, tunnel ID allocation, firewall reload safety
- [docs/internals/smart-protocol.md](docs/internals/smart-protocol.md) — SSE-tick design, RLock threading, cancel semantics, protocol restrictions
- [docs/internals/server-switch-internals.md](docs/internals/server-switch-internals.md) — WG hot-swap vs OVPN teardown, cert handling, latency probe constraints
- [docs/internals/tunnel-strategy-internals.md](docs/internals/tunnel-strategy-internals.md) — Strategy pattern design, protocol behaviour matrix, how to add a new protocol
- [docs/internals/router-layer-internals.md](docs/internals/router-layer-internals.md) — Three-layer router architecture (SSH + tools + facades), constructor injection, testing patterns
- [docs/internals/proton-api-gotchas.md](docs/internals/proton-api-gotchas.md) — persistent vs session certs, cert deletion limitation, library attribute renames, OVPN username suffixes
- [docs/internals/source-of-truth.md](docs/internals/source-of-truth.md) — full field tables, JSON schema, sync mechanisms, ipset naming
- [docs/internals/debugging-catalogue.md](docs/internals/debugging-catalogue.md) — historical debugging stories and hard-won invariants
- [docs/internals/router-features-translation.md](docs/internals/router-features-translation.md) — feature → router artifact mapping
- [docs/internals/split-vpn-internals.md](docs/internals/split-vpn-internals.md) — split VPNs (Barracuda work VPN): netns + qemu emulation, fwmark/table slots, fail-closed routing, OTP handling
- [docs/internals/activity-internals.md](docs/internals/activity-internals.md) — per-device DNS/connection history: router spool pulled by the app, dnsmasq logging via the coordinator, event-time attribution, egress from the reply tuple, DuckDB

## Quick Start

```bash
# Backend
source venv/bin/activate
python backend/app.py            # Flask on http://localhost:5000

# Frontend dev (hot reload on :5173, proxies API to :5000)
cd frontend && npm run dev

# Frontend build (outputs to static/)
cd frontend && npm run build

# Tests
source venv/bin/activate && python -m pytest tests/     # Backend tests
cd frontend && npx vitest run                           # Frontend unit tests
cd frontend && npx playwright test                      # Frontend E2E tests (needs backend running)
cd frontend && npx playwright test --ui                 # E2E with interactive UI
```

## Source-of-Truth Rules

**Every piece of state lives at exactly one source. The router is always the source of truth.** Read [docs/internals/source-of-truth.md](docs/internals/source-of-truth.md) for full details.

- **Router-canonical**: tunnel health, kill switch, profile name, device→VPN assignments (kernel WG + OpenVPN), device info — always read live, never cached locally
- **Router backup is source of truth for profile_store.json**: On every unlock, the app pulls `profile_store.bak.json` from the router and overwrites local. No timestamp comparison. New router (no backup) = clean slate (empty store). Swapping back to old router restores its backup.
- **Proton-canonical**: server name/country/city/load/score — refreshed every ~15min (loads) / ~3h (full list)
- **Local+Router** (`profile_store.json` + ipset): proton-wg device assignments — persisted locally in `device_assignments` for recovery after ipset flush, and applied to router ipsets. Local store is source of truth; router ipsets are derived.
- **Local-only** (`profile_store.json`): color, icon, server_scope, options, wg_key, cert_expiry, non-VPN assignments
- VPN profiles have **no** `name`, `status`, or `kill_switch` field locally
- `display_order` is local (unified across all profile types); router section order is synced for routing priority only

## Router Interaction Safety Rules

**CRITICAL — violating these rules can kill internet for all devices on the network.**

### SAFE commands (OK to run via SSH):
- `uci show/get/set/add_list/del_list/delete/commit/reorder/rename` — config reads/writes
- `/etc/init.d/vpn-client restart` — only when no tunnels are stuck connecting. **Side effect**: flushes ALL `src_mac_*` ipsets (kernel WG/OVPN). Proton-wg ipsets use `pwg_mac_*` prefix and are **immune** to vpn-client restart. Device assignments are also persisted in `.macs` files on the router — the firewall include script (`mangle_rules.sh`) repopulates ipsets from these files on every firewall reload.
- `ipset add/del` — MAC-assignment ipsets
- `/etc/init.d/firewall reload` — safe (~0.22s, WG survives). **NOT** `firewall restart` (re-runs rtp2.sh). See [docs/internals/proton-wg-internals.md](docs/internals/proton-wg-internals.md).
- `wg show`, `ifstatus`, `ipset list`, `iptables -L -n`, `ubus call gl-clients list/status`, `cat`, `grep`, `ls`, `ps` — read-only

### NEVER run these (refused in code by `shared/router/guard.py`):
- `/etc/init.d/network reload` or `restart` — bricks all routing
- `/etc/init.d/firewall restart` — re-runs `rtp2.sh`, takes locks, deletes our interfaces, corrupts route policy rules
- `rtp2.sh` directly — same reason
- `ifup` / `ifdown` — bypasses vpn-client, creates catch-all routes
- `conntrack -D` — breaks active connections

## No Real Network Data or PII in the Repo

**The repo is public. Nothing from the live network goes into a tracked file or a commit message.** That covers code, comments, tests, fixtures, docs and commit messages. Live values are fine in chat, logs and local gitignored files.

- **Never commit**: real IPs or subnets (WAN address/subnet, ISP IPv6 prefixes, modem, VPN-pushed ranges, work hosts and DNS, reserved LAN IPs of real devices), real MAC addresses, hostnames, device names, WiFi SSIDs, company/employer names, VPN server hostnames, domains, usernames, emails or people's names.
- **Use example values instead**: IPs from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (public) or `10.0.x.x` (private), and `2001:db8::/32` for IPv6. Use MACs like `aa:bb:cc:dd:ee:01`, keeping a real MAC's first octet only when a test needs its locally-administered bit. Use names like `corp.example`, `vpn.example.com`, `Example-PC`, `Work-WiFi`, "Alice".
- The app's own design constants (`10.250.N.x` split-VPN veths, GL's default `192.168.8.1`/`192.168.9.x` LANs, fwmarks, table numbers) are fine.
- Before every commit and push, scan the diff and the message for live values (`git diff --cached | grep -E '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|([0-9a-f]{2}:){5}'`) and replace anything real. If a real value is already pushed, scrub the history (`git filter-repo --replace-text`) and force-push.

## Design System Rules

See [docs/internals/design-system.md](docs/internals/design-system.md) for the full Sentry-inspired reference and [docs/internals/design-tokens.md](docs/internals/design-tokens.md) for the token catalog.

- **Always consult design-system.md before creating or modifying UI components**
- **Never hardcode colors, fonts, shadows, or radii in component `<style>` blocks** — use `var(--token-name)` from `frontend/src/app.css` `:root`
- Buttons use uppercase text with `letter-spacing: 0.2px`

## Testing a Change

```bash
# Backend
source venv/bin/activate && python -m pytest tests/ --tb=short

# Frontend unit tests
cd frontend && export NVM_DIR="$HOME/.nvm" && . "$NVM_DIR/nvm.sh" && npx vitest run

# Frontend E2E tests (requires backend running on :5000). They run against the
# LIVE app and router: a spec may only delete what it created itself.
cd frontend && export NVM_DIR="$HOME/.nvm" && . "$NVM_DIR/nvm.sh" && npx playwright test

# Frontend build (must be rebuilt before user tests in browser — Flask serves static/)
cd frontend && export NVM_DIR="$HOME/.nvm" && . "$NVM_DIR/nvm.sh" && npm run build

# Restart server (KEEP secrets.enc and config.json — never delete them).
# Runs as the systemd unit flint-vpn-manager.service; it auto-unlocks from SOPS.
sudo systemctl restart flint-vpn-manager.service
```

## Debugging

### Logs
- `logs/app.log` — actions: connect/disconnect/create/delete/assign
- `logs/error.log` — errors and exceptions with stack traces
- `logs/access.log` — HTTP request log
- Also viewable from Dashboard → Sidebar → Logs

### Common Issues
- **Status out of sync**: check `uci show route_policy.fvpn_rule_XXXX.enabled` and `wg show wgclientN`
- **Device not in expected group**: `uci show route_policy | grep from_mac`, check `VPNService._resolve_device_assignments` (`modules/vpn_routing/application/vpn_service.py`)
- **Orphan `@rule[N]`**: open dashboard to trigger self-heal, or `uci rename` manually
- **VPN slow**: try different server. Filogic 880 does 200–400 Mbps WG (CPU-bound, no HW offload)
- **Connecting forever**: `wg show` (latest handshake), `logread | grep openvpn`

### SSH to Router
```bash
ssh root@192.168.8.1    # Key auth via ~/.ssh/id_ed25519
```

## Environment

- **Python**: 3.14 with `--system-site-packages` venv (for Proton libs from GTK app)
- **Node**: v24 via nvm (`export NVM_DIR="$HOME/.nvm" && . "$NVM_DIR/nvm.sh"`)
- **Router**: GL.iNet Flint 2 (GL-MT6000), firmware 4.11.0, OpenWrt 21.02
- **SSH**: Key auth (`~/.ssh/id_ed25519` → router root)
- **ProtonVPN**: Session from GTK app via system keyring. User has 2FA enabled.
