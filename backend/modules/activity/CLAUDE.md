# modules/activity — per-device DNS / connection / usage history

Read `docs/internals/activity-internals.md` and
`docs/adr/0002-activity-pull-spool.md` first.

## Shape

- **Router** buffers, the **app pulls**. `fvpn-activity` (procd, two
  instances) copytruncates dnsmasq query logs + a `conntrack -E` stream into
  gzip chunks every 60s under `/tmp/fvpn_activity/spool` (50 MB cap, oldest
  dropped and counted). The app fetches a chunk, stores its rows **and** its
  `ChunkId` (boot_id + seq) in one DuckDB transaction, then `rm`s it. Re-runs
  after any crash are no-ops; nothing is acked before it's committed.
- dnsmasq logging is owned by `shared.router.coordination.DnsmasqInstances`
  — never write `log-*` options from here.
- Storage: `backend/data/activity.duckdb` (gitignored, local-only, never in the
  router backup). Raw events are kept forever; enrichment (`site_info`,
  `ip_info`) is joined at query time so re-labelling rewrites no history.

## Rules

- `domain/` is pure: parsers, attribution, ingest. Device/group are attributed
  **at event time** — IP→MAC from the chunk's own neigh/lease/gl-clients
  snapshot, group from `GroupHistory`. Never use live router state to
  attribute an old chunk.
- Only `is_global` destinations from LAN clients become connections. The
  connmark is 0 for normal flows (only DNS is saved) — egress comes from the
  device's group, refined to `split:<N>` when the reply goes to `10.250.N.x`.
- HNAT offloads WAN-direct flows: their conntrack byte counts undercount.
  Device usage uses gl-clients counters only when they moved (they freeze on
  this firmware), else connection bytes (`source`). Online = gl-clients OR a
  fresh neighbour entry OR traffic in the chunk — gl-clients alone lies.
- dnsmasq lines have no year/zone: converted with the chunk header's router
  clock + tz. The Flint has no RTC — the clock is wrong right after boot.
- DuckDB: one connection, a cursor per call, all writes under the repo lock,
  bulk inserts via `UNNEST`. No indexes on event tables. Don't alias columns
  with SQL keywords (`by`), and `ORDER BY 2 + 3` sorts by a constant.
- Safety valve: if live logs pass 30 MB while the service is down, the
  collector uninstalls capture (`application/collect.py`).
- `legacy_device_directory.py` reads devices and networks from the devices
  and lan_access modules (callables from `bootstrap.py`); only groups still
  bridge to `services/` — switch to the vpn_routing API when it migrates.
- Test data uses `192.0.2.x`/`198.51.100.x`, `aa:bb:cc:dd:ee:0x`, example
  names. Netify/GeoIP data files are never committed.
