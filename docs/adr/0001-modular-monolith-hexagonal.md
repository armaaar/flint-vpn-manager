# ADR-0001: Modular monolith with hexagonal modules

## Status
Accepted (2026-12). **Migration complete (2026-12)**: every area now lives
in `backend/modules/<name>/`; the legacy layer packages, the `sys.modules`
shims, the `legacy_*` bridges and `service_registry.py` are gone. The
composition root is `backend/bootstrap.py`; the `system` module's
`SessionService` runs the modules' unlock/lock hooks. Current layout:
[docs/internals/backend-structure.md](../internals/backend-structure.md).

## Context
The backend was organised by technical layer (`routes/`, `services/`,
`router/facades/`, `vpn/`, `persistence/`) because it served one use case:
routing LAN devices through VPN tunnels. It now has several distinct
business areas (VPN routing, devices, LAN access, VPN bypass, split VPNs,
DNS filtering) and is gaining an analytics area (traffic activity) with its
own storage and language. Layer-first packaging spread each feature over
five or six packages and let features reach into each other:

- the same router artifacts written by several features with no owner
  (per-tunnel dnsmasq conf-dirs wiped by one feature, `ipv6_forward.sh`
  with two writers, `uci commit firewall` from seven places, chains racing
  for position 1);
- no lock on the shared SSH client, one fixed `uci batch` temp file;
- group/device lookups duplicated three times, cross-feature notifications
  hand-made in route handlers;
- safety rules (never `network restart`, never `rtp2.sh`) only in prose.

## Decision
A **modular monolith** (one process, one deploy):

- `backend/modules/<name>/` — one package per bounded context, hexagonal
  inside (domain / application + ports / inbound + outbound adapters). Other
  code imports a module only through its `module.py`.
- `backend/shared/` — the shared kernel: SSH transport with a command guard,
  generic CLI tools, coordinators that give each shared router resource one
  owner, the module protocol and background jobs. It imports nothing above it.
- A composition root (`backend/composition.py`, growing into `bootstrap.py`)
  builds the modules; the registry runs their unlock/lock hooks.
- Dependency rules are executable: `.importlinter` contracts run in the test
  suite.
- Light DDD: rich domain models only where real invariants exist (server
  scope cascade, protocol limits, smart-protocol state machine, split-VPN
  slots, activity attribution); thin CRUD stays thin.

Migration is incremental (strangler): new work (Activity) is built in the
target shape first; existing areas move one per commit with legacy aliases
(`sys.modules` shims) until their callers are gone.

## Consequences
Positive: each area changes in one place; shared router resources have one
owner; safety rules are enforced in code; modules are testable against fakes
of their ports.

Negative: more packages and indirection; temporary shims and `legacy_*`
bridges during migration (removed once it completed); contributors must
learn the module rules (`backend/modules/CLAUDE.md`).
