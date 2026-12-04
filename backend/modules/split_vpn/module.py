"""Split VPN module — public API and wiring.

Third-party VPNs (Barracuda CloudGen, SonicWall NetExtender) running on the
router in their own network namespace, carrying only selected destinations
for selected groups. See ``CLAUDE.md`` and
``docs/internals/split-vpn-internals.md``.
"""

from __future__ import annotations

import logging
import threading
from typing import Optional

import shared.persistence.secrets_manager as sm

from modules.split_vpn.adapters.inbound.http import create_blueprint
from modules.split_vpn.adapters.outbound import dns_resolver
from modules.split_vpn.adapters.outbound.config_store import ConfigVpnStore
from modules.split_vpn.adapters.outbound.peers import VpnRoutingGroups
from modules.split_vpn.adapters.outbound.router_split_vpn import RouterSplitVpn
from modules.split_vpn.adapters.outbound.runtime_artifacts import LocalRuntimeArtifacts
from modules.split_vpn.adapters.outbound.secrets import SecretsVault, sops_credentials
from modules.split_vpn.application.service import SplitVpnService
from shared.events import AssignmentChanged, EventBus, GroupDeleted
from shared.events import bus as default_bus
from shared.jobs import BackgroundJob
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")

MONITOR_INTERVAL = 60      # s between auto-connect passes
MONITOR_FIRST_PASS = 5     # s after unlock


def build_router_adapter(router) -> RouterSplitVpn:
    return RouterSplitVpn(router.uci, router)


class SplitVpnModule:
    name = "split_vpn"

    def __init__(self, events: EventBus = default_bus, start_jobs: bool = True,
                 vpn_routing: Optional[object] = None):
        self._vpn_routing = vpn_routing
        self._service: Optional[SplitVpnService] = None
        self._job: Optional[BackgroundJob] = None
        self._start_jobs = start_jobs
        self._lock = threading.Lock()
        events.subscribe(GroupDeleted, self._on_group_deleted)
        events.subscribe(AssignmentChanged, self._on_assignment_changed)

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[SplitVpnService]:
        return self._service

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self.service)

    def on_unlock(self, ctx: UnlockContext) -> None:
        svc = SplitVpnService(
            build_router_adapter(ctx.router),
            ConfigVpnStore(sm.config_store),
            SecretsVault(),
            sops_credentials,
            VpnRoutingGroups(self._vpn_routing),
            LocalRuntimeArtifacts(),
            dns_resolver.resolve,
        )
        svc.load_secrets(ctx.secrets or {})
        with self._lock:
            self._service = svc
        try:
            # marks/tables/DNS; the tunnels themselves need an OTP
            svc.reapply_all()
        except Exception as e:
            log.warning(f"Split VPN reapply on unlock failed: {e}")
        with self._lock:
            if self._start_jobs and self._job is None:
                self._job = BackgroundJob("split-vpn-monitor", MONITOR_INTERVAL, self._monitor,
                                          initial_delay=MONITOR_FIRST_PASS)
                self._job.start()

    def on_lock(self) -> None:
        with self._lock:
            job, self._job = self._job, None
            self._service = None
        if job is not None:
            job.stop()

    # ── Internal ─────────────────────────────────────────────────────────

    def _monitor(self) -> None:
        svc = self._service
        if svc is not None:
            svc.check_and_reconnect()

    def _on_group_deleted(self, event: GroupDeleted) -> None:
        svc = self._service
        if svc is not None:
            svc.on_group_deleted(event.group_id)

    def _on_assignment_changed(self, event: AssignmentChanged) -> None:
        svc = self._service
        if svc is not None:
            svc.on_assignment_changed()
