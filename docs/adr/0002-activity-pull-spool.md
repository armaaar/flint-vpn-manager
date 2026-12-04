# ADR-0002: Activity capture — router spool pulled by the app, stored in DuckDB

## Status
Accepted (2026-12-04)

## Context
We want per-device history of DNS lookups, connections (destination, port,
bytes) and presence/usage, viewable for the whole network, a LAN network, a
group or a device. The router has ~1 GB RAM, `/tmp` is tmpfs, and nothing
records this today. The app runs on a WSL2 host whose inbound reachability
from the LAN is fragile, and it may be offline for hours.

## Decision
- **Pull, not push.** A procd service on the router (`fvpn-activity`) turns
  dnsmasq query logs and a `conntrack -E -e NEW,DESTROY` stream into gzip
  chunks once a minute (copytruncate — no signals, works inside GL's dnsmasq
  ujail). Each chunk carries a header (boot_id, seq, router clock, tz, drops)
  and snapshots of `ip neigh`, DHCP leases and `gl-clients`. The spool is
  capped at 50 MB, oldest first, with a drop counter.
- The app pulls over the existing SSH session, stores a chunk's rows and its
  id in **one transaction**, then deletes the chunk on the router. Idempotent
  by `(boot_id, seq)`.
- **DuckDB** (embedded, columnar) instead of SQLite: append-only batch writes
  and GROUP BY scans over raw data kept forever; dictionary compression keeps
  the file small. Enrichment tables are joined at query time.
- Attribution happens at ingest, using the chunk's own snapshots and a
  recorded MAC→group history, so catching up after downtime is correct.

## Consequences
- A router reboot loses at most the un-pulled spool (about a minute normally).
- dnsmasq instances restart when capture is switched on/off (short DNS blip).
- HNAT undercounts bytes of WAN-direct flows; totals come from gl-clients.
- Traffic without a DNS lookup through the router (DoH, hard-coded IPs) shows
  as IP only.
- One writer process (Flask). The MCP server reads through the REST API.
