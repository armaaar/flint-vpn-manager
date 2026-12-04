"""Activity module — public API and wiring.

Per-device DNS, connection and usage history pulled from a bounded spool
on the router into DuckDB. See ``CLAUDE.md`` and
``docs/internals/activity-internals.md``.
"""

from __future__ import annotations

import logging
import shlex
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from modules.activity.adapters.inbound.http import create_blueprint
from modules.activity.adapters.outbound.duckdb_repository import DuckDbActivityRepository
from modules.activity.adapters.outbound.legacy_device_directory import LegacyDeviceDirectory
from modules.activity.adapters.outbound.classifiers import RouterDataClassifier
from modules.activity.adapters.outbound.dbip_geolocator import DbIpGeoLocator
from modules.activity.adapters.outbound.router_log_source import RouterActivityLogSource
from modules.activity.adapters.outbound.site_resolver import TldExtractSiteResolver
from modules.activity.application.capture import CaptureControl
from modules.activity.application.collect import CollectActivity
from modules.activity.application.enrich import RefreshEnrichment
from modules.activity.application.queries import ActivityQueries
from shared.jobs import BackgroundJob
from shared.module import UnlockContext
from shared.router.coordination.dnsmasq import DnsmasqInstances
from shared.router.tools import Uci

log = logging.getLogger("flintvpn")

COLLECT_EVERY = 60
REPAIR_EVERY = 600
ENRICH_EVERY = 300   # local lookups only; source data refresh is age-gated in the adapters


@dataclass
class ActivitySession:
    """Use cases bound to the unlocked router session."""

    collector: CollectActivity
    capture: CaptureControl
    queries: ActivityQueries
    enrichment: RefreshEnrichment
    jobs: list[BackgroundJob] = field(default_factory=list)

    def trigger_collect(self) -> None:
        for j in self.jobs:
            if j.name == "activity-collect":
                j.trigger()


def _router_file_reader(router):
    def read(path: str):
        data = router.exec_bytes(f"cat {shlex.quote(path)} 2>/dev/null || true", timeout=120)
        return data or None
    return read


class ActivityModule:
    name = "activity"

    def __init__(self, data_dir: Path, start_jobs: bool = True,
                 devices_service: Callable[[], Optional[object]] = lambda: None,
                 lan_service: Callable[[], Optional[object]] = lambda: None):
        self._data_dir = Path(data_dir)
        self._devices_service = devices_service
        self._lan_service = lan_service
        self._start_jobs = start_jobs
        self._repo: Optional[DuckDbActivityRepository] = None
        self._sites = None
        self._session: Optional[ActivitySession] = None
        self._lock = threading.Lock()

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(lambda: self._session)

    def on_unlock(self, ctx: UnlockContext) -> None:
        with self._lock:
            if self._session is not None:
                self._stop_jobs(self._session)
            if self._repo is None:
                self._data_dir.mkdir(parents=True, exist_ok=True)
                self._repo = DuckDbActivityRepository(self._data_dir / "activity.duckdb")
            if self._sites is None:
                self._sites = TldExtractSiteResolver()
            router = ctx.router
            source = RouterActivityLogSource(router, DnsmasqInstances(router, Uci(router)))
            directory = LegacyDeviceDirectory(ctx.bridges["legacy_registry"],
                                              self._devices, self._networks)
            collector = CollectActivity(source, self._repo, directory, self._sites)
            s = ActivitySession(
                collector=collector,
                capture=CaptureControl(source, self._repo, collector),
                queries=ActivityQueries(self._repo, directory),
                enrichment=RefreshEnrichment(
                    self._repo,
                    RouterDataClassifier(self._data_dir / "classify", _router_file_reader(router)),
                    DbIpGeoLocator(self._data_dir / "geo"),
                ),
            )
            s.jobs = [
                BackgroundJob("activity-collect", COLLECT_EVERY, collector.run, initial_delay=5),
                BackgroundJob("activity-repair", REPAIR_EVERY, self._repair(s), initial_delay=30),
                BackgroundJob("activity-enrich", ENRICH_EVERY, s.enrichment.run, initial_delay=120),
            ]
            if self._start_jobs:
                for j in s.jobs:
                    j.start()
            self._session = s

    def on_lock(self) -> None:
        with self._lock:
            if self._session is not None:
                self._stop_jobs(self._session)
            self._session = None

    # ── internals ────────────────────────────────────────────────────────

    def _devices(self) -> list[dict]:
        svc = self._devices_service()
        return svc.list_devices() if svc is not None else []

    def _networks(self) -> list[dict]:
        svc = self._lan_service()
        return svc.get_networks() if svc is not None else []

    @staticmethod
    def _repair(s: ActivitySession):
        def run():
            fixed = s.capture.repair()
            if fixed:
                log.info(f"Activity: repaired {', '.join(fixed)}")
        return run

    @staticmethod
    def _stop_jobs(s: ActivitySession) -> None:
        for j in s.jobs:
            j.stop()
