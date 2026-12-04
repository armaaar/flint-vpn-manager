"""Spool chunk format written by the router's ``activity_spool.sh``.

    #FVPN-ACTIVITY 1
    #boot=<boot_id> seq=<n> time=<epoch> tz=<+hhmm> drops=<n>
    #section neigh            ← `ip neigh show`
    #section leases           ← /tmp/dhcp.leases
    #section clients          ← `ubus call gl-clients list` (JSON)
    #section addr             ← `ip -o addr show` (address → interface, for egress)
    #section dns <instance>   ← copytruncated dnsmasq query log
    #section conn             ← copytruncated `conntrack -E` output
    #end

``#end`` marks a complete chunk (the file is also written to a temp name
and renamed). Log lines never start with ``#section`` (dnsmasq lines start
with a month name, conntrack lines with ``[``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

MAGIC = "#FVPN-ACTIVITY 1"
_HEADER_RE = re.compile(r"^#boot=(\S+) seq=(\d+) time=(\d+) tz=([+-]\d{4}) drops=(\d+)")


@dataclass(frozen=True)
class ChunkHeader:
    boot: str
    seq: int
    router_time: datetime        # naive UTC, router clock at write
    tz_offset: timedelta         # router local time = UTC + tz_offset
    drops: int                   # chunks deleted by the router's size cap so far


@dataclass
class Chunk:
    header: ChunkHeader
    complete: bool
    neigh: list[str] = field(default_factory=list)
    leases: list[str] = field(default_factory=list)
    clients: str = ""
    addr: list[str] = field(default_factory=list)
    dns: dict[str, list[str]] = field(default_factory=dict)
    conn: list[str] = field(default_factory=list)


class ChunkFormatError(ValueError):
    pass


def _parse_tz(s: str) -> timedelta:
    sign = -1 if s[0] == "-" else 1
    return sign * timedelta(hours=int(s[1:3]), minutes=int(s[3:5]))


def parse_chunk(text: str) -> Chunk:
    lines = text.splitlines()
    if len(lines) < 2 or lines[0].strip() != MAGIC:
        raise ChunkFormatError("not an activity chunk")
    m = _HEADER_RE.match(lines[1])
    if not m:
        raise ChunkFormatError(f"bad chunk header: {lines[1][:120]!r}")
    header = ChunkHeader(
        boot=m.group(1),
        seq=int(m.group(2)),
        router_time=datetime.fromtimestamp(int(m.group(3)), timezone.utc).replace(tzinfo=None),
        tz_offset=_parse_tz(m.group(4)),
        drops=int(m.group(5)),
    )
    chunk = Chunk(header=header, complete=False)
    clients: list[str] = []
    target: list[str] | None = None
    for line in lines[2:]:
        if line.startswith("#section "):
            parts = line.split()
            name = parts[1] if len(parts) > 1 else ""
            if name == "neigh":
                target = chunk.neigh
            elif name == "leases":
                target = chunk.leases
            elif name == "clients":
                target = clients
            elif name == "addr":
                target = chunk.addr
            elif name == "dns" and len(parts) > 2:
                target = chunk.dns.setdefault(parts[2], [])
            elif name == "conn":
                target = chunk.conn
            else:
                target = None
            continue
        if line.strip() == "#end":
            chunk.complete = True
            break
        if target is not None and line:
            target.append(line)
    chunk.clients = "\n".join(clients)
    return chunk
