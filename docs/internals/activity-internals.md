# Activity internals

Per-device DNS, connection and usage history. Module: `backend/modules/activity/`
(rules in its `CLAUDE.md`), decision: `docs/adr/0002-activity-pull-spool.md`,
UI: `frontend/src/features/activity/`.

## Pipeline

```
router                                              app (WSL host)
──────                                              ──────────────
dnsmasq ×N ──log-queries=extra──► /tmp/fvpn_dnslog_<inst>.log
conntrack -E NEW,DESTROY ───────► /tmp/fvpn_activity/conn.log
        every 60s: activity_spool.sh copytruncates both, adds snapshots
        ──► /tmp/fvpn_activity/spool/<boot_id>-<seq>.gz   (50 MB cap)
                                                    CollectActivity (60s job):
                                  ◄── ls / cat ───  list → fetch → parse → ingest
                                                    store rows + chunk id (1 tx)
                                  ◄── rm ────────── ack
```

- **Copytruncate** (`cat f; : > f`) works for both writers: dnsmasq opens its
  log with O_APPEND and conntrack is started with `>>`, so no signals, pids or
  renames are needed, and it works through GL's ujail bind mount. A line
  being written during the cut can be torn — the parsers drop unparsable
  first/last lines.
- **Chunk format** (`domain/chunk.py`): magic line, header
  `#boot= seq= time= tz= drops=`, sections `neigh`, `leases`, `clients`
  (gl-clients JSON), `addr` (`ip -o addr`), `dns <instance>`, `conn`, then
  `#end`. Written to `.<name>.tmp` then `mv`-ed, so a visible chunk is whole.
- **Idempotency**: `ingested_chunks(boot, seq)` is written in the same DuckDB
  transaction as the rows. A chunk already stored (crash between commit and
  `rm`) is just deleted on the next run.
- **Cap**: when the spool passes 50 MB (~a day of normal traffic, 25–40 KB per
  chunk) the oldest chunk is deleted and `drops` incremented (shown in the UI).
- **Safety valve**: live logs > 30 MB with the service down → the collector
  uninstalls capture (`application/collect.py`).

## dnsmasq query logging

Owned by `shared/router/coordination/dnsmasq.py` (`DnsmasqInstances`). GL
instances (main + `wgclientN`) run in a procd ujail that only mounts the UCI
`logfacility` path writable — so logging is UCI `logqueries`/`logfacility`,
never a conf-dir snippet (that kills LAN DNS). Standalone `protonwgN` get
config lines from the proton-wg facade (`STANDALONE_LOG_SHELL`). The flag
`/etc/fvpn/dnsmasq_query_log.on` is the truth. Logs live directly in `/tmp`
(a subdirectory doesn't exist yet at boot → dnsmasq fails to start).

Enabling/disabling restarts dnsmasq once (~2–30s DNS blip, rate-limited).
`CaptureControl` serialises enable/disable/repair — a repair mid-enable saw
half-applied config. The repair job (every 10 min) re-applies drifted
instances (GL recreates `wgclientN` sections) and redeploys/restarts the
service if a script changed (the running loop keeps the old inode otherwise).

## Attribution (at ingest, pure `domain/ingest.py`)

| Field | Source |
|---|---|
| device (MAC) | the chunk's own `ip neigh` + leases + gl-clients snapshot — correct when catching up after downtime, covers IPv6 privacy addresses |
| group | `GroupHistory` — MAC→group intervals recorded each collect run |
| network | client IP ∈ LAN network CIDRs |
| domain of a connection | latest DNS answer containing the destination IP, same device first, then any device (TTL 6h) |
| site | registrable domain via tldextract (bundled suffix list, no network) |
| egress | reply tuple: NAT rewrites the reply destination to the exit interface's address (`addr` snapshot): tunnel → the group's VPN, WAN → `wan`, `10.250.N.x` → `split:N`; unknown/not NATed → the group's configured egress |

All Proton WG tunnels share `10.2.0.2`, so a tunnel hit keeps the group's
own tunnel label. VPN egress is labelled with the owning group in the UI.
The connmark is only saved for DNS flows on this firmware — never derive
egress from marks.

Only flows to `is_global` destinations from LAN clients become connections
(no router-originated traffic, no LAN↔LAN, no DNS to the router). A NEW
without DESTROY stays in `pending_connections` (persisted, survives app
restarts) and is dropped after 2 days or a router reboot.

## Known limits

- **HNAT** offloads WAN-direct flows: conntrack bytes undercount them.
- **No domain** for DoH / Private DNS / hard-coded IPs, and for connections
  to IPs a device resolved before capture started (warm-up).
- **gl-clients** is stale on this firmware (frozen counters, active devices
  shown offline, `br-lan` only), so most usage is summed connection bytes —
  see Presence and usage.
- dnsmasq lines carry no year/zone: converted with the chunk header's router
  clock and tz. No RTC — timestamps right after a router boot can be off
  until NTP syncs.
- A router reboot loses the un-pulled spool (about a minute normally).

## Presence and usage

One `presence` row per device per chunk (≈ per minute), for every MAC in
gl-clients, the neighbour table (`br-*`) or this chunk's traffic. A device
is **online** if any source says so:

- gl-clients `online` — unreliable here: `gl_clients_update` marks active
  devices offline and freezes their counters, and only tracks `br-lan`;
- a neighbour entry in `REACHABLE`/`DELAY`/`PROBE`/`PERMANENT` (`STALE` alone
  is not proof either way — idle phones sit there for hours);
- DNS or a connection from the device in that chunk.

Counters (`total_rx/tx`) come only from gl-clients. **Usage** per device
uses the sum of positive counter deltas when they moved in the range
(`source: "router"`, includes HNAT-offloaded traffic), else the device's
connection bytes (`source: "connections"`, shown as "flows" — misses
offloaded and non-internet traffic). `online_minutes` counts online rows.

## Storage (DuckDB, `backend/data/activity.duckdb`)

Event tables `dns_queries`, `connections`, `presence` (no indexes — columnar
scans), `pending_connections`, `ingested_chunks`, `devices_seen`,
`group_history`; enrichment `site_info`, `ip_info` joined at query time.
One connection, a cursor per call, writes under one lock, bulk inserts via
`UNNEST`. Raw history is kept forever. The file is local-only — not in the
router backup, not in git.
