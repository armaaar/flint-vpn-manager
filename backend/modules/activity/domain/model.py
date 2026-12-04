"""Activity value objects."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalize_mac(mac: str) -> str:
    m = (mac or "").strip().lower().replace("-", ":")
    if not _MAC_RE.match(m):
        raise ValueError(f"Invalid MAC: {mac!r}")
    return m


def utcnow() -> datetime:
    """Naive UTC 'now' — every timestamp in this module is naive UTC."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ScopeKind(str, Enum):
    ALL = "all"
    NETWORK = "network"
    GROUP = "group"
    DEVICE = "device"


@dataclass(frozen=True)
class Scope:
    """What part of the LAN a query covers."""

    kind: ScopeKind
    id: Optional[str] = None

    @classmethod
    def parse(cls, kind: str, id: Optional[str] = None) -> "Scope":
        try:
            k = ScopeKind(kind)
        except ValueError:
            raise ValueError(f"Unknown scope: {kind!r}") from None
        if k is ScopeKind.ALL:
            return cls(k, None)
        if not id:
            raise ValueError(f"Scope {k.value} needs an id")
        if k is ScopeKind.DEVICE:
            id = normalize_mac(id)
        return cls(k, id)


@dataclass(frozen=True)
class TimeRange:
    start: datetime
    end: datetime

    def __post_init__(self):
        if self.end <= self.start:
            raise ValueError("TimeRange end must be after start")

    @classmethod
    def last(cls, seconds: int, now: Optional[datetime] = None) -> "TimeRange":
        end = now or utcnow()
        return cls(end - timedelta(seconds=seconds), end)

    @property
    def seconds(self) -> float:
        return (self.end - self.start).total_seconds()

    def bucket_seconds(self) -> int:
        """Time-series bucket size giving ~60–120 points for the range."""
        for b in (60, 300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400):
            if self.seconds / b <= 120:
                return b
        return 30 * 86400


class DnsOutcome(str, Enum):
    FORWARDED = "forwarded"   # answered by the upstream resolver
    CACHED = "cached"         # answered from dnsmasq's cache
    BLOCKED = "blocked"       # answered 0.0.0.0/:: by a blocklist (adblock)
    LOCAL = "local"           # answered from local config/hosts
    NXDOMAIN = "nxdomain"     # name does not exist
    NODATA = "nodata"         # name exists, no record of that type
    UNANSWERED = "unanswered" # no answer seen (timeout, or answer in next chunk)


@dataclass
class DnsQuery:
    ts: datetime
    instance: str
    client_ip: str
    qname: str
    qtype: str
    outcome: DnsOutcome = DnsOutcome.UNANSWERED
    answers: list[str] = field(default_factory=list)
    upstream: Optional[str] = None


class ConnEventKind(str, Enum):
    NEW = "NEW"
    DESTROY = "DESTROY"


@dataclass(frozen=True)
class ConnEvent:
    kind: ConnEventKind
    ts: datetime
    id: int
    proto: str
    src: str
    dst: str
    sport: Optional[int]
    dport: Optional[int]
    reply_src: Optional[str] = None
    reply_dst: Optional[str] = None
    bytes_orig: int = 0
    bytes_reply: int = 0
    packets_orig: int = 0
    packets_reply: int = 0


@dataclass(frozen=True)
class DeviceSnapshot:
    """A device as seen at a moment: who had which IP, in which group/network."""

    mac: str
    ip: str
    group_id: Optional[str] = None
    zone: Optional[str] = None


@dataclass
class Connection:
    """A finished (or still open, ``ts_end`` None) device connection."""

    conn_id: int
    boot: str
    ts_start: Optional[datetime]
    ts_end: Optional[datetime]
    mac: Optional[str]
    src_ip: str
    group_id: Optional[str]
    zone: Optional[str]
    proto: str
    dst_ip: str
    dst_port: Optional[int]
    domain: Optional[str]
    site: Optional[str]
    egress: Optional[str]
    bytes_up: int = 0
    bytes_down: int = 0
    packets_up: int = 0
    packets_down: int = 0


@dataclass(frozen=True)
class PresenceSample:
    ts: datetime
    mac: str
    ip: Optional[str]
    online: bool
    iface: Optional[str]
    total_rx: Optional[int]
    total_tx: Optional[int]
    name: Optional[str] = None
    group_id: Optional[str] = None
    zone: Optional[str] = None


@dataclass(frozen=True)
class ChunkId:
    """Router spool chunk identity: (boot_id, per-boot sequence).

    Not the epoch: the Flint has no RTC, so its clock can repeat after a
    reboot; boot_id is fresh every boot.
    """

    boot: str
    seq: int

    def __str__(self) -> str:
        return f"{self.boot}-{self.seq}"

    @classmethod
    def parse(cls, s: str) -> "ChunkId":
        boot, _, seq = s.rpartition("-")
        if not boot or not seq.isdigit():
            raise ValueError(f"Bad chunk id: {s!r}")
        return cls(boot, int(seq))
