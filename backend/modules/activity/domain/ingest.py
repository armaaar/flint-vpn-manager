"""Turn one parsed spool chunk into storable activity rows.

Pure: everything that needs outside knowledge (registrable domain, which
LAN network an IP is in, a device's group at a moment, a group's egress)
comes in through ``IngestContext`` callables. Cross-chunk state — the DNS
answer index and connections still open (NEW seen, DESTROY not yet) — is
passed in and updated in place.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Optional

from modules.activity.domain.attribution import (
    ANSWER_TTL,
    AnswerIndex,
    egress_of_flow,
    is_internet_destination,
)
from modules.activity.domain.chunk import Chunk
from modules.activity.domain.conntrack_log import parse_conntrack_line
from modules.activity.domain.dnsmasq_log import is_router_query, parse_dnsmasq_lines
from modules.activity.domain.model import (
    ChunkId,
    ConnEventKind,
    Connection,
    DnsQuery,
    PresenceSample,
)
from modules.activity.domain.snapshot import (
    ip_to_mac_map,
    parse_addrs,
    parse_gl_clients,
    parse_leases,
    parse_neigh_presence,
)

# An open connection whose DESTROY never came (lost event, router reboot)
# is dropped after this long.
PENDING_MAX_AGE = timedelta(days=2)


@dataclass
class IngestContext:
    site_of: Callable[[str], Optional[str]]
    zone_of: Callable[[str], Optional[str]]
    group_at: Callable[[str, datetime], Optional[str]]
    egress_of: Callable[[Optional[str]], Optional[str]]
    answers: AnswerIndex
    pending: dict[tuple[str, int], Connection]


@dataclass
class DnsRow:
    query: DnsQuery
    mac: Optional[str]
    group_id: Optional[str]
    zone: Optional[str]
    site: Optional[str]


@dataclass
class IngestBatch:
    chunk_id: ChunkId
    router_time: datetime
    drops: int
    dns: list[DnsRow] = field(default_factory=list)
    connections: list[Connection] = field(default_factory=list)
    pending_upserts: list[Connection] = field(default_factory=list)
    pending_deletes: list[tuple[str, int]] = field(default_factory=list)
    presence: list[PresenceSample] = field(default_factory=list)
    names: dict[str, str] = field(default_factory=dict)
    skipped_lines: int = 0


def ingest_chunk(chunk: Chunk, ctx: IngestContext) -> IngestBatch:
    h = chunk.header
    batch = IngestBatch(chunk_id=ChunkId(h.boot, h.seq), router_time=h.router_time, drops=h.drops)

    clients = parse_gl_clients(chunk.clients, h.router_time)
    ip_mac = ip_to_mac_map(chunk.neigh, chunk.leases, clients)
    _, lease_names = parse_leases(chunk.leases)
    iface_of = parse_addrs(chunk.addr)

    def device_of(ip: str) -> Optional[str]:
        return ip_mac.get(ip.lower())

    for c in clients:
        if c.name:
            batch.names[c.mac] = c.name
    for mac, name in lease_names.items():
        batch.names.setdefault(mac, name)

    # DNS — first, so this chunk's answers can explain this chunk's connections
    for instance, lines in chunk.dns.items():
        for q in parse_dnsmasq_lines(lines, instance, h.router_time, h.tz_offset):
            if is_router_query(q):
                continue
            mac = device_of(q.client_ip)
            site = ctx.site_of(q.qname)
            batch.dns.append(DnsRow(
                query=q, mac=mac,
                group_id=ctx.group_at(mac, q.ts) if mac else None,
                zone=ctx.zone_of(q.client_ip),
                site=site,
            ))
            for ip in q.answers:
                ctx.answers.add(mac, ip, q.qname, q.ts)

    # Connections
    for line in chunk.conn:
        ev = parse_conntrack_line(line)
        if ev is None:
            batch.skipped_lines += 1
            continue
        key = (h.boot, ev.id)
        if ev.kind is ConnEventKind.NEW:
            conn = _open_connection(ev, h.boot, device_of, ctx, iface_of)
            if conn is not None:
                ctx.pending[key] = conn
                batch.pending_upserts.append(conn)
            continue
        conn = ctx.pending.pop(key, None)
        if conn is not None:
            batch.pending_deletes.append(key)
        else:
            conn = _open_connection(ev, h.boot, device_of, ctx, iface_of, started=False)
            if conn is None:
                continue
        conn.ts_end = ev.ts
        conn.bytes_up, conn.bytes_down = ev.bytes_orig, ev.bytes_reply
        conn.packets_up, conn.packets_down = ev.packets_orig, ev.packets_reply
        batch.connections.append(conn)

    # Forget open connections that will never close (lost DESTROY / reboot)
    cutoff = h.router_time - PENDING_MAX_AGE
    for k, c in list(ctx.pending.items()):
        if k[0] != h.boot or (c.ts_start and c.ts_start < cutoff):
            del ctx.pending[k]
            batch.pending_deletes.append(k)
    ctx.answers.evict_before(h.router_time - ANSWER_TTL)

    _presence(batch, h.router_time, clients, parse_neigh_presence(chunk.neigh), ctx)

    return batch


def _presence(batch: IngestBatch, ts: datetime, clients: list[PresenceSample],
              neigh: dict[str, tuple[Optional[str], str, bool]], ctx: IngestContext) -> None:
    """One presence row per device seen in the chunk.

    Online if any source says so: gl-clients (often stale on this firmware —
    it marks active devices offline and only tracks br-lan), a fresh neighbour
    entry, or traffic in this chunk (idle phones sit in STALE for hours).
    Counters only come from gl-clients and stay NULL for everyone else.
    """
    active: dict[str, str] = {}
    for mac, ip in [(r.mac, r.query.client_ip) for r in batch.dns] + \
            [(c.mac, c.src_ip) for c in batch.connections + batch.pending_upserts]:
        if mac:
            active.setdefault(mac, ip)
    gl = {c.mac: c for c in clients}
    for mac in sorted(set(gl) | set(neigh) | set(active)):
        g = gl.get(mac)
        n_ip, n_dev, n_online = neigh.get(mac, (None, None, False))
        ip = (g.ip if g else None) or n_ip or active.get(mac)
        batch.presence.append(PresenceSample(
            ts=ts, mac=mac, ip=ip,
            online=bool(g and g.online) or n_online or mac in active,
            iface=(g.iface if g else None) or n_dev,
            total_rx=g.total_rx if g else None, total_tx=g.total_tx if g else None,
            name=g.name if g else None,
            group_id=ctx.group_at(mac, ts),
            zone=ctx.zone_of(ip) if ip else None,
        ))


def _open_connection(ev, boot, device_of, ctx: IngestContext, iface_of: dict[str, str],
                     started: bool = True) -> Optional[Connection]:
    if not is_internet_destination(ev.dst):
        return None
    mac = device_of(ev.src)
    zone = ctx.zone_of(ev.src)
    if mac is None and zone is None:
        return None  # not from a LAN client (router-originated, tunnel-internal)
    domain = ctx.answers.lookup(mac, ev.dst, ev.ts)
    group = ctx.group_at(mac, ev.ts) if mac else None
    egress = egress_of_flow(ev.reply_dst, iface_of, ctx.egress_of(group))
    return Connection(
        conn_id=ev.id, boot=boot,
        ts_start=ev.ts if started else None, ts_end=None,
        mac=mac, src_ip=ev.src, group_id=group, zone=zone,
        proto=ev.proto, dst_ip=ev.dst, dst_port=ev.dport,
        domain=domain, site=ctx.site_of(domain) if domain else None,
        egress=egress,
    )
