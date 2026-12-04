"""CollectActivity — pull spool chunks from the router into storage.

For each chunk on the router, oldest first:
  fetch → parse → attribute → store rows **and** the chunk id in one
  transaction → delete the chunk on the router.
A chunk already stored (crash between commit and delete) is just deleted.
Re-running after any failure is therefore safe: nothing is lost (the
router keeps a chunk until it's committed) and nothing is stored twice.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Optional

from modules.activity.application.ports import (
    ActivityLogSource,
    ActivityRepository,
    DeviceDirectory,
    SiteResolver,
)
from modules.activity.domain.attribution import ANSWER_TTL, AnswerIndex
from modules.activity.domain.chunk import ChunkFormatError, parse_chunk
from modules.activity.domain.groups import GroupHistory
from modules.activity.domain.ingest import IngestBatch, IngestContext, ingest_chunk
from modules.activity.domain.model import ChunkId, utcnow

log = logging.getLogger("flintvpn")

# Live (not yet spooled) logs above this mean the spool loop is dead:
# capture is switched off before the router's RAM fills.
LIVE_LOG_LIMIT = 30 * 1024 * 1024
MAX_CHUNKS_PER_RUN = 120


@dataclass
class CollectResult:
    chunks: int = 0
    dns: int = 0
    connections: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    safety_tripped: bool = False


class CollectActivity:
    def __init__(
        self,
        source: ActivityLogSource,
        repo: ActivityRepository,
        directory: DeviceDirectory,
        sites: SiteResolver,
        clock: Callable[[], datetime] = utcnow,
        max_chunks: int = MAX_CHUNKS_PER_RUN,
    ):
        self._source = source
        self._repo = repo
        self._directory = directory
        self._sites = sites
        self._clock = clock
        self._max = max_chunks
        self._answers: Optional[AnswerIndex] = None
        self._pending = None
        self._history: Optional[GroupHistory] = None
        self.last_result: Optional[CollectResult] = None
        self.last_run: Optional[datetime] = None

    # cross-chunk state, lazily loaded from storage (survives app restarts)
    def _warm(self) -> None:
        if self._answers is None:
            self._answers = AnswerIndex()
            for mac, ip, domain, ts in self._repo.recent_answers(self._clock() - ANSWER_TTL):
                self._answers.add(mac, ip, domain, ts)
        if self._pending is None:
            self._pending = self._repo.load_pending()
        if self._history is None:
            self._history = GroupHistory(self._repo.group_history())

    def run(self) -> CollectResult:
        result = CollectResult()
        self._warm()
        now = self._clock()

        status = self._source.status()
        if not status.capture_enabled and status.spool_files == 0:
            self._finish(result, now)
            return result
        if status.live_log_bytes > LIVE_LOG_LIMIT and not status.service_running:
            log.error("Activity: router logs growing with the spool loop down — disabling capture")
            self._source.uninstall()
            result.safety_tripped = True
            self._finish(result, now)
            return result

        changes = self._history.observe(self._directory.current_groups(), now)
        if changes:
            self._repo.record_group_changes(changes)

        ctx = self._context()
        for cid in self._source.list_chunks()[: self._max]:
            try:
                if self._repo.has_chunk(cid):
                    self._source.ack(cid)
                    continue
                batch = self._ingest_one(cid, ctx)
                if batch is None:
                    result.skipped += 1
                else:
                    self._repo.store_batch(batch)
                    result.chunks += 1
                    result.dns += len(batch.dns)
                    result.connections += len(batch.connections)
                self._source.ack(cid)
            except Exception as e:  # leave the chunk on the router, retry next run
                log.warning(f"Activity: chunk {cid} failed: {e}", exc_info=True)
                result.errors.append(f"{cid}: {e}")
                # reload cross-chunk state: the failed chunk may have half-updated it
                self._pending = None
                self._answers = None
                break
        self._finish(result, now)
        return result

    def _finish(self, result: CollectResult, now: datetime) -> None:
        self.last_result = result
        self.last_run = now

    def _ingest_one(self, cid: ChunkId, ctx: IngestContext) -> Optional[IngestBatch]:
        raw = self._source.fetch(cid)
        try:
            chunk = parse_chunk(raw)
        except ChunkFormatError as e:
            log.warning(f"Activity: dropping unreadable chunk {cid}: {e}")
            return None
        if not chunk.complete:
            log.warning(f"Activity: chunk {cid} is truncated — ingesting what's there")
        return ingest_chunk(chunk, ctx)

    def _context(self) -> IngestContext:
        nets = []
        for n in self._directory.networks():
            for cidr in n.cidrs:
                try:
                    nets.append((ipaddress.ip_network(cidr, strict=False), n.zone))
                except ValueError:
                    continue
        egress = {g.id: g.egress for g in self._directory.groups()}
        cache: dict[str, Optional[str]] = {}

        def zone_of(ip: str) -> Optional[str]:
            if ip in cache:
                return cache[ip]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                cache[ip] = None
                return None
            zone = next((z for net, z in nets if addr.version == net.version and addr in net), None)
            cache[ip] = zone
            return zone

        history = self._history

        return IngestContext(
            site_of=self._sites.site_of,
            zone_of=zone_of,
            group_at=lambda mac, ts: history.at(mac, ts) if mac else None,
            # devices outside every group use the router's default route (WAN)
            egress_of=lambda gid: egress.get(gid) if gid else "wan",
            answers=self._answers,
            pending=self._pending,
        )
