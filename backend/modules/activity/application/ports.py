"""Ports — everything the activity use cases need from outside.

Implemented by ``adapters/outbound``; tests use in-memory fakes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Protocol

from modules.activity.domain.ingest import IngestBatch
from modules.activity.domain.model import ChunkId, Connection, Scope, TimeRange


# ── Router spool ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SpoolStatus:
    capture_enabled: bool
    service_running: bool
    spool_files: int
    spool_bytes: int
    live_log_bytes: int        # dnsmasq + conntrack logs not yet spooled
    drops: int                 # chunks deleted by the router's size cap (this boot)
    router_time: Optional[datetime]


class ActivityLogSource(Protocol):
    def install(self) -> None: ...
    def uninstall(self) -> None: ...
    def repair(self) -> list[str]: ...
    def status(self) -> SpoolStatus: ...
    def list_chunks(self) -> list[ChunkId]: ...
    def fetch(self, chunk_id: ChunkId) -> str: ...
    def ack(self, chunk_id: ChunkId) -> None: ...


# ── Other modules / legacy (devices, groups, LAN networks) ──────────────


@dataclass(frozen=True)
class GroupInfo:
    id: str
    name: str
    type: str                  # vpn / no_vpn / no_internet
    egress: Optional[str]      # "vpn:<iface>" / "wan" / "blocked"
    color: Optional[str] = None
    icon: Optional[str] = None


@dataclass(frozen=True)
class NetworkInfo:
    zone: str
    name: str
    cidrs: tuple[str, ...]


class DeviceDirectory(Protocol):
    def current_groups(self) -> dict[str, Optional[str]]: ...   # mac → group id
    def names(self) -> dict[str, str]: ...                      # mac → display name
    def groups(self) -> list[GroupInfo]: ...
    def networks(self) -> list[NetworkInfo]: ...


# ── Enrichment ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Geo:
    country: Optional[str]     # ISO-3166 alpha-2
    city: Optional[str]
    asn: Optional[int]
    org: Optional[str]


@dataclass(frozen=True)
class Classification:
    category: Optional[str]
    app: Optional[str]
    source: str                # blocklist / netify / ut1


class GeoLocator(Protocol):
    def available(self) -> bool: ...
    def lookup(self, ip: str) -> Optional[Geo]: ...
    def refresh(self) -> bool: ...


class DomainClassifier(Protocol):
    def classify(self, site: str) -> Optional[Classification]: ...
    def refresh(self) -> bool: ...


class SiteResolver(Protocol):
    def site_of(self, domain: str) -> Optional[str]: ...    # registrable domain


# ── Storage ──────────────────────────────────────────────────────────────


class ActivityRepository(Protocol):
    # ingest
    def has_chunk(self, chunk_id: ChunkId) -> bool: ...
    def store_batch(self, batch: IngestBatch) -> None: ...
    def load_pending(self) -> dict[tuple[str, int], Connection]: ...
    def recent_answers(self, since: datetime) -> list[tuple[Optional[str], str, str, datetime]]: ...
    def group_history(self) -> list[tuple[str, Optional[str], datetime]]: ...
    def record_group_changes(self, changes: list[tuple[str, Optional[str], datetime]]) -> None: ...
    # enrichment
    def unclassified_sites(self, limit: int) -> list[str]: ...
    def save_classifications(self, rows: list[tuple[str, Optional[Classification]]]) -> None: ...
    def unlocated_ips(self, limit: int) -> list[str]: ...
    def save_geo(self, rows: list[tuple[str, Optional[Geo]]]) -> None: ...
    def reset_enrichment(self, sites: bool = True, ips: bool = True) -> None: ...
    # queries
    def summary(self, scope: Scope, tr: TimeRange, bucket_seconds: int, top: int) -> dict: ...
    def list_dns(self, scope: Scope, tr: TimeRange, search: Optional[str], outcome: Optional[str],
                 limit: int, offset: int) -> dict: ...
    def list_connections(self, scope: Scope, tr: TimeRange, search: Optional[str],
                         limit: int, offset: int) -> dict: ...
    def domain_detail(self, site: str, scope: Scope, tr: TimeRange) -> dict: ...
    def stats(self) -> dict: ...
    def known_device_names(self) -> dict[str, str]: ...
