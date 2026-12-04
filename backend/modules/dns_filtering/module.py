"""DNS filtering module — public API and wiring.

Ad/tracker blocking at the DNS level: the merged blocklist
(``/etc/fvpn/blocklist.hosts``) is loaded with ``addn-hosts`` by the dnsmasq
instance of every group that has ``adblock`` on. Refreshed daily. See
``CLAUDE.md``.
"""

from __future__ import annotations

import logging
import threading
from typing import Optional

import shared.persistence.secrets_manager as sm

from modules.dns_filtering.adapters.inbound.http import create_blueprint
from modules.dns_filtering.adapters.outbound import http_fetcher
from modules.dns_filtering.adapters.outbound.config_store import ConfigFilterStore
from modules.dns_filtering.adapters.outbound.peers import AdblockTargets
from modules.dns_filtering.adapters.outbound.router_adblock import RouterAdblock
from modules.dns_filtering.application.service import DnsFilteringService
from shared.events import EventBus, GroupChanged
from shared.events import bus as default_bus
from shared.jobs import BackgroundJob
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")

DAILY_CHECK_INTERVAL = 60  # s — the check itself is a date compare


def build_router_adapter(router) -> RouterAdblock:
    return RouterAdblock(router.uci, router.ipset_tool, router.iptables,
                         router.service_ctl, router, ip6tables=router.ip6tables)


class DnsFilteringModule:
    name = "dns_filtering"

    def __init__(self, events: EventBus = default_bus, start_jobs: bool = True,
                 vpn_routing: Optional[object] = None):
        self._vpn_routing = vpn_routing
        self._service: Optional[DnsFilteringService] = None
        self._job: Optional[BackgroundJob] = None
        self._start_jobs = start_jobs
        self._lock = threading.Lock()
        events.subscribe(GroupChanged, self._on_group_changed)

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[DnsFilteringService]:
        return self._service

    def sync(self) -> None:
        """Re-target the blocklist to the current groups (no-op while locked)."""
        svc = self._service
        if svc is not None:
            svc.sync()

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self.service)

    def on_unlock(self, ctx: UnlockContext) -> None:
        svc = DnsFilteringService(
            build_router_adapter(ctx.router),
            ConfigFilterStore(sm.config_store),
            http_fetcher.fetch,
            AdblockTargets(self._vpn_routing),
        )
        with self._lock:
            self._service = svc
            if self._start_jobs and self._job is None:
                self._job = BackgroundJob("dns-filtering-daily", DAILY_CHECK_INTERVAL,
                                          self._daily, initial_delay=DAILY_CHECK_INTERVAL)
                self._job.start()

    def on_lock(self) -> None:
        with self._lock:
            job, self._job = self._job, None
            self._service = None
        if job is not None:
            job.stop()

    # ── Internal ─────────────────────────────────────────────────────────

    def _daily(self) -> None:
        svc = self._service
        if svc is not None:
            svc.daily_update()

    def _on_group_changed(self, event: GroupChanged) -> None:
        self.sync()
