"""DuckDB storage for activity — append-only events kept forever.

Why DuckDB: the workload is batched appends (one chunk per minute) plus
large GROUP BY scans over all history. Columnar storage dictionary-
compresses the repetitive strings (MACs, sites, group ids) and scans
aggregate fast without rollup tables. Rows arrive in time order, so the
per-row-group min/max zonemaps make ``ts`` range filters cheap — no
indexes on event tables (DuckDB ART indexes are memory-hungry).

Concurrency: one process-wide connection; each call uses its own
``cursor()`` (thread-safe). All writes go through ``_write_lock``.

Labels (site category/app, IP geo) live in ``site_info``/``ip_info`` and are
joined at query time, so refreshing a source re-labels history.
"""

from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

import duckdb

from modules.activity.application.ports import Classification, Geo
from modules.activity.domain.ingest import IngestBatch
from modules.activity.domain.model import ChunkId, Connection, Scope, ScopeKind, TimeRange, utcnow

SCHEMA_VERSION = 1

_SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta(key VARCHAR PRIMARY KEY, value VARCHAR)",
    """CREATE TABLE IF NOT EXISTS ingested_chunks(
        chunk_id VARCHAR PRIMARY KEY, router_time TIMESTAMP, ingested_at TIMESTAMP,
        dns_rows INTEGER, conn_rows INTEGER, drops INTEGER)""",
    """CREATE TABLE IF NOT EXISTS dns_queries(
        ts TIMESTAMP NOT NULL, mac VARCHAR, client_ip VARCHAR, group_id VARCHAR, zone VARCHAR,
        instance VARCHAR, qname VARCHAR, site VARCHAR, qtype VARCHAR, outcome VARCHAR,
        answers VARCHAR[], upstream VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS connections(
        ts_start TIMESTAMP, ts_end TIMESTAMP NOT NULL, mac VARCHAR, src_ip VARCHAR,
        group_id VARCHAR, zone VARCHAR, proto VARCHAR, dst_ip VARCHAR, dst_port INTEGER,
        domain VARCHAR, site VARCHAR, egress VARCHAR,
        bytes_up BIGINT, bytes_down BIGINT, packets_up BIGINT, packets_down BIGINT)""",
    """CREATE TABLE IF NOT EXISTS pending_connections(
        boot VARCHAR, conn_id BIGINT, ts_start TIMESTAMP, mac VARCHAR, src_ip VARCHAR,
        group_id VARCHAR, zone VARCHAR, proto VARCHAR, dst_ip VARCHAR, dst_port INTEGER,
        domain VARCHAR, site VARCHAR, egress VARCHAR, PRIMARY KEY (boot, conn_id))""",
    """CREATE TABLE IF NOT EXISTS presence(
        ts TIMESTAMP NOT NULL, mac VARCHAR, ip VARCHAR, group_id VARCHAR, zone VARCHAR,
        online BOOLEAN, iface VARCHAR, total_rx BIGINT, total_tx BIGINT)""",
    "CREATE TABLE IF NOT EXISTS devices_seen(mac VARCHAR PRIMARY KEY, name VARCHAR, last_seen TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS group_history(mac VARCHAR, group_id VARCHAR, since TIMESTAMP)",
    """CREATE TABLE IF NOT EXISTS site_info(
        site VARCHAR PRIMARY KEY, category VARCHAR, app VARCHAR, source VARCHAR, updated_at TIMESTAMP)""",
    """CREATE TABLE IF NOT EXISTS ip_info(
        ip VARCHAR PRIMARY KEY, country VARCHAR, city VARCHAR, asn INTEGER, org VARCHAR,
        updated_at TIMESTAMP)""",
]

# Reverse-DNS lookups are noise in "top sites".
_NOT_NOISE = "coalesce(site, '') NOT IN ('in-addr.arpa', 'ip6.arpa')"


def _scope(scope: Scope) -> tuple[str, list]:
    if scope.kind is ScopeKind.ALL:
        return "TRUE", []
    col = {ScopeKind.NETWORK: "zone", ScopeKind.GROUP: "group_id", ScopeKind.DEVICE: "mac"}[scope.kind]
    return f"{col} = ?", [scope.id]


def _iso(v):
    return v.isoformat() + "Z" if isinstance(v, datetime) else v


class DuckDbActivityRepository:
    def __init__(self, path: str | os.PathLike, threads: int = 2, memory_limit: str = "512MB"):
        self._path = str(path)
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._con = duckdb.connect(self._path, config={"threads": threads, "memory_limit": memory_limit})
        self._write_lock = threading.Lock()
        self._migrate()

    def close(self) -> None:
        self._con.close()

    @contextmanager
    def _cur(self):
        cur = self._con.cursor()
        try:
            yield cur
        finally:
            cur.close()

    @contextmanager
    def _tx(self):
        with self._write_lock, self._cur() as cur:
            cur.begin()
            try:
                yield cur
                cur.commit()
            except Exception:
                cur.rollback()
                raise

    def _migrate(self) -> None:
        with self._tx() as cur:
            for stmt in _SCHEMA:
                cur.execute(stmt)
            row = cur.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            if row is None:
                cur.execute("INSERT INTO meta VALUES ('schema_version', ?)", [str(SCHEMA_VERSION)])

    # ── Ingest ───────────────────────────────────────────────────────────

    def has_chunk(self, chunk_id: ChunkId) -> bool:
        with self._cur() as cur:
            return cur.execute("SELECT 1 FROM ingested_chunks WHERE chunk_id = ?",
                               [str(chunk_id)]).fetchone() is not None

    @staticmethod
    def _bulk(cur, table: str, types: list[str], columns: list[list]) -> None:
        if not columns or not columns[0]:
            return
        unnest = ", ".join(f"UNNEST(${i + 1}::{t}[])" for i, t in enumerate(types))
        cur.execute(f"INSERT INTO {table} SELECT * FROM (SELECT {unnest})", columns)

    def store_batch(self, batch: IngestBatch) -> None:
        now = utcnow()
        with self._tx() as cur:
            d = batch.dns
            self._bulk(cur, "dns_queries",
                       ["TIMESTAMP", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR",
                        "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR[]", "VARCHAR"],
                       [[r.query.ts for r in d], [r.mac for r in d], [r.query.client_ip for r in d],
                        [r.group_id for r in d], [r.zone for r in d], [r.query.instance for r in d],
                        [r.query.qname for r in d], [r.site for r in d], [r.query.qtype for r in d],
                        [r.query.outcome.value for r in d], [list(r.query.answers) for r in d],
                        [r.query.upstream for r in d]])
            c = batch.connections
            self._bulk(cur, "connections",
                       ["TIMESTAMP", "TIMESTAMP", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR",
                        "VARCHAR", "INTEGER", "VARCHAR", "VARCHAR", "VARCHAR",
                        "BIGINT", "BIGINT", "BIGINT", "BIGINT"],
                       [[x.ts_start for x in c], [x.ts_end for x in c], [x.mac for x in c],
                        [x.src_ip for x in c], [x.group_id for x in c], [x.zone for x in c],
                        [x.proto for x in c], [x.dst_ip for x in c], [x.dst_port for x in c],
                        [x.domain for x in c], [x.site for x in c], [x.egress for x in c],
                        [x.bytes_up for x in c], [x.bytes_down for x in c],
                        [x.packets_up for x in c], [x.packets_down for x in c]])
            for boot, cid in batch.pending_deletes:
                cur.execute("DELETE FROM pending_connections WHERE boot = ? AND conn_id = ?", [boot, cid])
            closed = set(batch.pending_deletes)
            p = [x for x in batch.pending_upserts if (x.boot, x.conn_id) not in closed]
            for x in p:
                cur.execute("DELETE FROM pending_connections WHERE boot = ? AND conn_id = ?",
                            [x.boot, x.conn_id])
            self._bulk(cur, "pending_connections",
                       ["VARCHAR", "BIGINT", "TIMESTAMP", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR",
                        "VARCHAR", "VARCHAR", "INTEGER", "VARCHAR", "VARCHAR", "VARCHAR"],
                       [[x.boot for x in p], [x.conn_id for x in p], [x.ts_start for x in p],
                        [x.mac for x in p], [x.src_ip for x in p], [x.group_id for x in p],
                        [x.zone for x in p], [x.proto for x in p], [x.dst_ip for x in p],
                        [x.dst_port for x in p], [x.domain for x in p], [x.site for x in p],
                        [x.egress for x in p]])
            s = batch.presence
            self._bulk(cur, "presence",
                       ["TIMESTAMP", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "BOOLEAN",
                        "VARCHAR", "BIGINT", "BIGINT"],
                       [[x.ts for x in s], [x.mac for x in s], [x.ip for x in s], [x.group_id for x in s],
                        [x.zone for x in s], [x.online for x in s], [x.iface for x in s],
                        [x.total_rx for x in s], [x.total_tx for x in s]])
            for mac, name in batch.names.items():
                cur.execute(
                    "INSERT INTO devices_seen VALUES (?, ?, ?) ON CONFLICT (mac) DO UPDATE "
                    "SET name = excluded.name, last_seen = excluded.last_seen",
                    [mac, name, batch.router_time])
            # register new sites / IPs for enrichment (labelled later)
            sites = sorted({r.site for r in d if r.site} | {x.site for x in c if x.site})
            if sites:
                cur.execute("INSERT INTO site_info (site) SELECT UNNEST($1::VARCHAR[]) "
                            "ON CONFLICT DO NOTHING", [sites])
            ips = sorted({x.dst_ip for x in c})
            if ips:
                cur.execute("INSERT INTO ip_info (ip) SELECT UNNEST($1::VARCHAR[]) "
                            "ON CONFLICT DO NOTHING", [ips])
            cur.execute("INSERT INTO ingested_chunks VALUES (?, ?, ?, ?, ?, ?)",
                        [str(batch.chunk_id), batch.router_time, now, len(d), len(c), batch.drops])

    def load_pending(self) -> dict[tuple[str, int], Connection]:
        with self._cur() as cur:
            rows = cur.execute(
                "SELECT boot, conn_id, ts_start, mac, src_ip, group_id, zone, proto, dst_ip, "
                "dst_port, domain, site, egress FROM pending_connections").fetchall()
        out = {}
        for (boot, cid, ts, mac, src, gid, zone, proto, dst, dport, domain, site, egress) in rows:
            out[(boot, cid)] = Connection(
                conn_id=cid, boot=boot, ts_start=ts, ts_end=None, mac=mac, src_ip=src,
                group_id=gid, zone=zone, proto=proto, dst_ip=dst, dst_port=dport,
                domain=domain, site=site, egress=egress)
        return out

    def recent_answers(self, since: datetime):
        with self._cur() as cur:
            return cur.execute(
                "SELECT mac, UNNEST(answers) AS ip, qname, ts FROM dns_queries "
                "WHERE ts >= ? AND len(answers) > 0 ORDER BY ts", [since]).fetchall()

    def group_history(self):
        with self._cur() as cur:
            return cur.execute("SELECT mac, group_id, since FROM group_history ORDER BY since").fetchall()

    def record_group_changes(self, changes) -> None:
        if not changes:
            return
        with self._tx() as cur:
            self._bulk(cur, "group_history", ["VARCHAR", "VARCHAR", "TIMESTAMP"],
                       [[c[0] for c in changes], [c[1] for c in changes], [c[2] for c in changes]])

    # ── Enrichment ───────────────────────────────────────────────────────

    def unclassified_sites(self, limit: int) -> list[str]:
        with self._cur() as cur:
            return [r[0] for r in cur.execute(
                "SELECT site FROM site_info WHERE updated_at IS NULL LIMIT ?", [limit]).fetchall()]

    def save_classifications(self, rows: list[tuple[str, Optional[Classification]]]) -> None:
        if not rows:
            return
        with self._tx() as cur:
            cur.execute(
                "UPDATE site_info SET category = v.category, app = v.app, source = v.source, updated_at = ? "
                "FROM (SELECT unnest(?::VARCHAR[]) AS site, unnest(?::VARCHAR[]) AS category, "
                "unnest(?::VARCHAR[]) AS app, unnest(?::VARCHAR[]) AS source) v WHERE site_info.site = v.site",
                [utcnow(), [r[0] for r in rows],
                 [r[1].category if r[1] else None for r in rows],
                 [r[1].app if r[1] else None for r in rows],
                 [r[1].source if r[1] else None for r in rows]])

    def unlocated_ips(self, limit: int) -> list[str]:
        with self._cur() as cur:
            return [r[0] for r in cur.execute(
                "SELECT ip FROM ip_info WHERE updated_at IS NULL LIMIT ?", [limit]).fetchall()]

    def save_geo(self, rows: list[tuple[str, Optional[Geo]]]) -> None:
        if not rows:
            return
        with self._tx() as cur:
            cur.execute(
                "UPDATE ip_info SET country = v.country, city = v.city, asn = v.asn, org = v.org, updated_at = ? "
                "FROM (SELECT unnest(?::VARCHAR[]) AS ip, unnest(?::VARCHAR[]) AS country, "
                "unnest(?::VARCHAR[]) AS city, unnest(?::BIGINT[]) AS asn, unnest(?::VARCHAR[]) AS org) v "
                "WHERE ip_info.ip = v.ip",
                [utcnow(), [r[0] for r in rows],
                 [r[1].country if r[1] else None for r in rows],
                 [r[1].city if r[1] else None for r in rows],
                 [r[1].asn if r[1] else None for r in rows],
                 [r[1].org if r[1] else None for r in rows]])

    def reset_enrichment(self, sites: bool = True, ips: bool = True) -> None:
        """Mark labels stale so the next run re-labels history (after a data refresh)."""
        with self._tx() as cur:
            if sites:
                cur.execute("UPDATE site_info SET updated_at = NULL")
            if ips:
                cur.execute("UPDATE ip_info SET updated_at = NULL")

    # ── Queries ──────────────────────────────────────────────────────────

    def summary(self, scope: Scope, tr: TimeRange, bucket_seconds: int, top: int) -> dict:
        sw, sp = _scope(scope)
        dns_w = f"ts >= ? AND ts < ? AND {sw}"
        con_w = f"ts_end >= ? AND ts_end < ? AND {sw}"
        p = [tr.start, tr.end] + sp
        with self._cur() as cur:
            k_dns = cur.execute(
                f"SELECT count(*), count(*) FILTER (WHERE outcome = 'blocked'), "
                f"count(DISTINCT site) FILTER (WHERE {_NOT_NOISE}), count(DISTINCT mac) "
                f"FROM dns_queries WHERE {dns_w}", p).fetchone()
            k_con = cur.execute(
                f"SELECT count(*), coalesce(sum(bytes_up), 0), coalesce(sum(bytes_down), 0), "
                f"count(DISTINCT dst_ip), coalesce(sum(bytes_up + bytes_down) FILTER (WHERE domain IS NULL), 0) "
                f"FROM connections WHERE {con_w}", p).fetchone()

            series: dict = {}
            for b, q, bl in cur.execute(
                    f"SELECT time_bucket(to_seconds(?), ts) b, count(*), "
                    f"count(*) FILTER (WHERE outcome = 'blocked') FROM dns_queries WHERE {dns_w} "
                    f"GROUP BY b ORDER BY b", [bucket_seconds] + p).fetchall():
                series[b] = {"t": _iso(b), "queries": q, "blocked": bl, "bytes_up": 0, "bytes_down": 0}
            for b, up, down in cur.execute(
                    f"SELECT time_bucket(to_seconds(?), ts_end) b, sum(bytes_up), sum(bytes_down) "
                    f"FROM connections WHERE {con_w} GROUP BY b ORDER BY b", [bucket_seconds] + p).fetchall():
                row = series.setdefault(b, {"t": _iso(b), "queries": 0, "blocked": 0})
                row["bytes_up"], row["bytes_down"] = int(up or 0), int(down or 0)

            top_sites_sql = f"""
                WITH d AS (SELECT site, count(*) q, count(*) FILTER (WHERE outcome = 'blocked') b,
                                  count(DISTINCT mac) devs
                           FROM dns_queries WHERE {dns_w} AND site IS NOT NULL AND {_NOT_NOISE}
                           GROUP BY site),
                     c AS (SELECT c.site, sum(bytes_up + bytes_down) bytes, count(*) conns,
                                  arg_max(ii.country, bytes_up + bytes_down) country
                           FROM connections c LEFT JOIN ip_info ii ON ii.ip = c.dst_ip
                           WHERE {con_w.replace('ts_end', 'c.ts_end')} AND c.site IS NOT NULL
                           GROUP BY c.site)
                SELECT coalesce(d.site, c.site) s, coalesce(d.q, 0), coalesce(d.b, 0), coalesce(d.devs, 0),
                       coalesce(c.bytes, 0), coalesce(c.conns, 0), c.country, si.category, si.app
                FROM d FULL OUTER JOIN c ON d.site = c.site
                LEFT JOIN site_info si ON si.site = coalesce(d.site, c.site)
                ORDER BY {{order}} DESC LIMIT ?"""
            cols = ["site", "queries", "blocked", "devices", "bytes", "connections", "country",
                    "category", "app"]

            def sites(order):
                return [dict(zip(cols, r)) for r in cur.execute(
                    top_sites_sql.format(order=order), p + p + [top]).fetchall()]

            top_by_queries = sites("coalesce(d.q, 0)")
            top_by_bytes = sites("coalesce(c.bytes, 0)")

            cats: dict = {}
            for cat, q, bl in cur.execute(
                    f"SELECT coalesce(si.category, 'unknown'), count(*), "
                    f"count(*) FILTER (WHERE outcome = 'blocked') FROM dns_queries d "
                    f"LEFT JOIN site_info si ON si.site = d.site WHERE {dns_w.replace('ts', 'd.ts', 1)} "
                    f"AND {_NOT_NOISE.replace('site', 'd.site')} GROUP BY 1", p).fetchall():
                cats[cat] = {"category": cat, "queries": q, "blocked": bl, "bytes": 0}
            for cat, by in cur.execute(
                    f"SELECT coalesce(si.category, 'unknown'), sum(bytes_up + bytes_down) FROM connections c "
                    f"LEFT JOIN site_info si ON si.site = c.site "
                    f"WHERE {con_w.replace('ts_end', 'c.ts_end')} GROUP BY 1", p).fetchall():
                cats.setdefault(cat, {"category": cat, "queries": 0, "blocked": 0, "bytes": 0})["bytes"] = int(by or 0)

            countries = [dict(zip(["country", "bytes", "connections", "sites"], r)) for r in cur.execute(
                f"SELECT coalesce(ii.country, '??'), sum(bytes_up + bytes_down) AS nbytes, count(*), "
                f"count(DISTINCT c.site) FROM connections c LEFT JOIN ip_info ii ON ii.ip = c.dst_ip "
                f"WHERE {con_w.replace('ts_end', 'c.ts_end')} GROUP BY 1 ORDER BY nbytes DESC LIMIT ?",
                p + [top]).fetchall()]

            outcomes = dict(cur.execute(
                f"SELECT outcome, count(*) FROM dns_queries WHERE {dns_w} GROUP BY 1", p).fetchall())
            egress = [dict(zip(["egress", "bytes", "connections"], r)) for r in cur.execute(
                f"SELECT coalesce(egress, 'unknown'), sum(bytes_up + bytes_down) AS nbytes, count(*) "
                f"FROM connections WHERE {con_w} GROUP BY 1 ORDER BY nbytes DESC", p).fetchall()]

            devices = groups = networks = None
            if scope.kind is not ScopeKind.DEVICE:
                devices = self._top_by(cur, "mac", dns_w, con_w, p, top)
            if scope.kind in (ScopeKind.ALL, ScopeKind.NETWORK):
                groups = self._top_by(cur, "group_id", dns_w, con_w, p, top)
            if scope.kind in (ScopeKind.ALL, ScopeKind.GROUP):
                networks = self._top_by(cur, "zone", dns_w, con_w, p, top)
            usage = self._usage(cur, sw, sp, tr)

        return {
            "kpis": {
                "queries": k_dns[0], "blocked": k_dns[1], "sites": k_dns[2], "devices": k_dns[3],
                "connections": k_con[0], "bytes_up": int(k_con[1]), "bytes_down": int(k_con[2]),
                "destinations": k_con[3], "bytes_unattributed": int(k_con[4]),
            },
            "series": [series[k] for k in sorted(series)],
            "top_sites": top_by_queries,
            "top_sites_by_bytes": top_by_bytes,
            "categories": sorted(cats.values(), key=lambda c: (-c["queries"], -c["bytes"])),
            "countries": countries,
            "outcomes": outcomes,
            "egress": egress,
            "top_devices": devices,
            "top_groups": groups,
            "top_networks": networks,
            "usage": usage,
        }

    @staticmethod
    def _top_by(cur, col: str, dns_w: str, con_w: str, p: list, top: int) -> list[dict]:
        rows = cur.execute(
            f"""WITH d AS (SELECT {col} k, count(*) q, count(*) FILTER (WHERE outcome = 'blocked') b
                           FROM dns_queries WHERE {dns_w} AND {col} IS NOT NULL GROUP BY 1),
                     c AS (SELECT {col} k, sum(bytes_up) up, sum(bytes_down) down, count(*) n
                           FROM connections WHERE {con_w} AND {col} IS NOT NULL GROUP BY 1)
                SELECT coalesce(d.k, c.k), coalesce(d.q, 0), coalesce(d.b, 0),
                       coalesce(c.up, 0), coalesce(c.down, 0), coalesce(c.n, 0)
                FROM d FULL OUTER JOIN c ON d.k = c.k
                ORDER BY coalesce(c.up, 0) + coalesce(c.down, 0) DESC, coalesce(d.q, 0) DESC LIMIT ?""",
            p + p + [top]).fetchall()
        return [dict(zip(["id", "queries", "blocked", "bytes_up", "bytes_down", "connections"], r))
                for r in rows]

    @staticmethod
    def _usage(cur, sw: str, sp: list, tr: TimeRange) -> list[dict]:
        """Per device: traffic and online time.

        Traffic comes from the router's gl-clients counters when they moved in
        the range (``br-lan`` only; includes HNAT-offloaded flows), otherwise
        from the device's connection bytes (``source = "connections"``,
        undercounts HNAT).
        """
        rows = cur.execute(
            f"""WITH s AS (SELECT mac, ts, online,
                                  total_rx - lag(total_rx) OVER w AS drx,
                                  total_tx - lag(total_tx) OVER w AS dtx
                           FROM presence WHERE ts >= ? AND ts < ? AND {sw} AND mac IS NOT NULL
                           WINDOW w AS (PARTITION BY mac ORDER BY ts)),
                     p AS (SELECT mac, sum(CASE WHEN drx > 0 THEN drx ELSE 0 END) rx,
                                  sum(CASE WHEN dtx > 0 THEN dtx ELSE 0 END) tx,
                                  -- gl-clients counters freeze on this firmware: trust them only if they moved
                                  count(*) FILTER (WHERE drx > 0 OR dtx > 0) counters,
                                  count(*) FILTER (WHERE online) mins,
                                  max(ts) FILTER (WHERE online) last_on
                           FROM s GROUP BY mac),
                     c AS (SELECT mac, sum(bytes_up) up, sum(bytes_down) down FROM connections
                           WHERE ts_end >= ? AND ts_end < ? AND {sw} AND mac IS NOT NULL GROUP BY mac),
                     u AS (SELECT coalesce(p.mac, c.mac) mac, coalesce(p.counters, 0) > 0 router,
                                  p.rx, p.tx, c.up, c.down, coalesce(p.mins, 0) mins, p.last_on
                           FROM p FULL OUTER JOIN c ON p.mac = c.mac)
                SELECT mac,
                       -- rx/tx are the router's view of the client: client download = router tx
                       CASE WHEN router THEN tx ELSE down END dl,
                       CASE WHEN router THEN rx ELSE up END ul,
                       mins, last_on, router
                FROM u ORDER BY coalesce(dl, 0) + coalesce(ul, 0) DESC, mins DESC""",
            [tr.start, tr.end] + sp + [tr.start, tr.end] + sp).fetchall()
        return [{"mac": r[0], "download": int(r[1] or 0), "upload": int(r[2] or 0),
                 "online_minutes": r[3], "last_online": _iso(r[4]),
                 "source": "router" if r[5] else "connections"} for r in rows]

    def list_dns(self, scope, tr, search, outcome, limit, offset) -> dict:
        sw, sp = _scope(scope)
        where = f"d.ts >= ? AND d.ts < ? AND {sw.replace('zone', 'd.zone').replace('group_id', 'd.group_id').replace('mac', 'd.mac')}"
        params: list = [tr.start, tr.end] + sp
        if search:
            where += " AND (d.qname ILIKE ? OR d.client_ip = ?)"
            params += [f"%{search}%", search]
        if outcome:
            where += " AND d.outcome = ?"
            params.append(outcome)
        with self._cur() as cur:
            total = cur.execute(f"SELECT count(*) FROM dns_queries d WHERE {where}", params).fetchone()[0]
            rows = cur.execute(
                f"SELECT d.ts, d.mac, d.client_ip, d.group_id, d.zone, d.qname, d.site, d.qtype, "
                f"d.outcome, d.answers, d.upstream, si.category, si.app FROM dns_queries d "
                f"LEFT JOIN site_info si ON si.site = d.site WHERE {where} "
                f"ORDER BY d.ts DESC LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
        cols = ["ts", "mac", "client_ip", "group_id", "zone", "qname", "site", "qtype", "outcome",
                "answers", "upstream", "category", "app"]
        return {"total": total, "items": [{k: _iso(v) for k, v in zip(cols, r)} for r in rows]}

    def list_connections(self, scope, tr, search, limit, offset) -> dict:
        sw, sp = _scope(scope)
        where = f"c.ts_end >= ? AND c.ts_end < ? AND {sw.replace('zone', 'c.zone').replace('group_id', 'c.group_id').replace('mac', 'c.mac')}"
        params: list = [tr.start, tr.end] + sp
        if search:
            where += " AND (c.domain ILIKE ? OR c.dst_ip = ?)"
            params += [f"%{search}%", search]
        with self._cur() as cur:
            total = cur.execute(f"SELECT count(*) FROM connections c WHERE {where}", params).fetchone()[0]
            rows = cur.execute(
                f"SELECT c.ts_start, c.ts_end, c.mac, c.src_ip, c.group_id, c.zone, c.proto, c.dst_ip, "
                f"c.dst_port, c.domain, c.site, c.egress, c.bytes_up, c.bytes_down, "
                f"ii.country, ii.city, ii.org, si.category, si.app FROM connections c "
                f"LEFT JOIN ip_info ii ON ii.ip = c.dst_ip LEFT JOIN site_info si ON si.site = c.site "
                f"WHERE {where} ORDER BY c.ts_end DESC LIMIT ? OFFSET ?",
                params + [limit, offset]).fetchall()
        cols = ["ts_start", "ts_end", "mac", "src_ip", "group_id", "zone", "proto", "dst_ip",
                "dst_port", "domain", "site", "egress", "bytes_up", "bytes_down", "country", "city",
                "org", "category", "app"]
        return {"total": total, "items": [{k: _iso(v) for k, v in zip(cols, r)} for r in rows]}

    def domain_detail(self, site: str, scope: Scope, tr: TimeRange) -> dict:
        sw, sp = _scope(scope)
        p = [tr.start, tr.end] + sp + [site]
        dns_w = f"ts >= ? AND ts < ? AND {sw} AND site = ?"
        con_w = f"ts_end >= ? AND ts_end < ? AND {sw} AND site = ?"
        with self._cur() as cur:
            info = cur.execute("SELECT category, app, source FROM site_info WHERE site = ?", [site]).fetchone()
            names = [dict(zip(["qname", "queries", "blocked"], r)) for r in cur.execute(
                f"SELECT qname, count(*), count(*) FILTER (WHERE outcome = 'blocked') FROM dns_queries "
                f"WHERE {dns_w} GROUP BY 1 ORDER BY 2 DESC LIMIT 50", p).fetchall()]
            devices = self._top_by(cur, "mac", dns_w, con_w, p, 50)
            ips = [dict(zip(["ip", "bytes", "connections", "country", "city", "org"], r)) for r in cur.execute(
                f"SELECT c.dst_ip, sum(bytes_up + bytes_down) AS nbytes, count(*), ii.country, ii.city, ii.org "
                f"FROM connections c LEFT JOIN ip_info ii ON ii.ip = c.dst_ip "
                f"WHERE {con_w.replace('ts_end', 'c.ts_end').replace('site =', 'c.site =')} "
                f"GROUP BY c.dst_ip, ii.country, ii.city, ii.org ORDER BY nbytes DESC LIMIT 50", p).fetchall()]
            first_last = cur.execute(f"SELECT min(ts), max(ts) FROM dns_queries WHERE {dns_w}", p).fetchone()
        return {
            "site": site,
            "category": info[0] if info else None,
            "app": info[1] if info else None,
            "source": info[2] if info else None,
            "names": names, "devices": devices, "ips": ips,
            "first_seen": _iso(first_last[0]), "last_seen": _iso(first_last[1]),
        }

    def stats(self) -> dict:
        with self._cur() as cur:
            dns = cur.execute("SELECT count(*), min(ts), max(ts) FROM dns_queries").fetchone()
            conns = cur.execute("SELECT count(*) FROM connections").fetchone()[0]
            chunks = cur.execute("SELECT count(*) FROM ingested_chunks").fetchone()[0]
            pending = cur.execute("SELECT count(*) FROM pending_connections").fetchone()[0]
            unlabelled = cur.execute(
                "SELECT (SELECT count(*) FROM site_info WHERE updated_at IS NULL), "
                "(SELECT count(*) FROM ip_info WHERE updated_at IS NULL)").fetchone()
        size = 0
        if self._path != ":memory:":
            for f in (self._path, f"{self._path}.wal"):   # recent writes live in the WAL until checkpoint
                if os.path.exists(f):
                    size += os.path.getsize(f)
        return {
            "dns_queries": dns[0], "connections": conns, "chunks": chunks,
            "open_connections": pending, "first_event": _iso(dns[1]), "last_event": _iso(dns[2]),
            "db_bytes": size, "unlabelled_sites": unlabelled[0], "unlabelled_ips": unlabelled[1],
        }

    def known_device_names(self) -> dict[str, str]:
        with self._cur() as cur:
            return dict(cur.execute("SELECT mac, name FROM devices_seen WHERE name IS NOT NULL").fetchall())
