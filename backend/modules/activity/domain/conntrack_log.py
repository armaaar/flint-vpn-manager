"""Parser for ``conntrack -E -e NEW,DESTROY -o timestamp,id`` lines.

Real lines (conntrack-tools 1.4.6)::

    [1796387430.568519]	    [NEW] tcp      6 120 SYN_SENT src=192.0.2.10 dst=198.51.100.7 sport=62264 dport=80 [UNREPLIED] src=198.51.100.7 dst=203.0.113.2 sport=80 dport=62264 id=1423525466
    [1796387430.532556]	[DESTROY] udp      17 src=192.0.2.10 dst=198.51.100.9 sport=23262 dport=443 packets=1 bytes=96 src=198.51.100.9 dst=203.0.113.2 sport=443 dport=23262 packets=1 bytes=124 mark=8192 id=3795697913

The first ``src/dst/sport/dport`` tuple is the original direction, the
second the reply direction (its ``dst`` is the router's egress address after
NAT). ``packets/bytes`` appear on DESTROY (accounting is on).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from modules.activity.domain.model import ConnEvent, ConnEventKind

_HEAD_RE = re.compile(r"^\[(?P<ts>\d+\.\d+)\]\s+\[(?P<kind>NEW|DESTROY)\]\s+(?P<proto>[a-z0-9]+)\s+\d+\s+(?P<rest>.*)$")
_KV_RE = re.compile(r"(\w+)=(\S+)")


def parse_conntrack_line(line: str) -> Optional[ConnEvent]:
    m = _HEAD_RE.match(line.strip())
    if not m:
        return None
    first: dict[str, str] = {}
    second: dict[str, str] = {}
    extra: dict[str, str] = {}
    current = first
    for k, v in _KV_RE.findall(m.group("rest")):
        if k == "src" and "src" in first:
            current = second           # the reply tuple starts at the 2nd src=
        if k in ("src", "dst", "sport", "dport", "packets", "bytes"):
            current.setdefault(k, v)
        else:
            extra[k] = v
    if "src" not in first or "dst" not in first or "id" not in extra:
        return None
    try:
        return ConnEvent(
            kind=ConnEventKind(m.group("kind")),
            ts=datetime.fromtimestamp(float(m.group("ts")), timezone.utc).replace(tzinfo=None),
            id=int(extra["id"]),
            proto=m.group("proto"),
            src=first["src"],
            dst=first["dst"],
            sport=int(first["sport"]) if "sport" in first else None,
            dport=int(first["dport"]) if "dport" in first else None,
            reply_src=second.get("src"),
            reply_dst=second.get("dst"),
            bytes_orig=int(first.get("bytes", 0)),
            bytes_reply=int(second.get("bytes", 0)),
            packets_orig=int(first.get("packets", 0)),
            packets_reply=int(second.get("packets", 0)),
        )
    except (ValueError, KeyError):
        return None
