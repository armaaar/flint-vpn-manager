"""VPN bypass module — public API and wiring.

Lets selected traffic (destination IPs/CIDRs, domains, ports; per group,
device or globally) skip the VPN and leave via WAN: a ``FVPN_BYPASS`` mangle
chain marks it 0x8000, table 1008 routes it out WAN. See ``CLAUDE.md``.
"""

from __future__ import annotations

import logging
import threading
from typing import Optional

import shared.persistence.secrets_manager as sm

from modules.vpn_bypass.adapters.inbound.http import create_blueprint
from modules.vpn_bypass.adapters.outbound.config_store import ConfigBypassStore
from modules.vpn_bypass.adapters.outbound.peers import GroupIpsets
from modules.vpn_bypass.adapters.outbound.router_vpn_bypass import RouterVpnBypass
from modules.vpn_bypass.application.service import VpnBypassService
from shared.events import EventBus, GroupDeleted
from shared.events import bus as default_bus
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")


def build_router_adapter(router) -> RouterVpnBypass:
    """The router adapter over a ``RouterAPI`` hub's tools."""
    return RouterVpnBypass(
        router.uci, router.ipset_tool, router.iptables, router.iproute,
        router.service_ctl, router, ip6tables=router.ip6tables,
    )


class VpnBypassModule:
    name = "vpn_bypass"

    def __init__(self, events: EventBus = default_bus, vpn_routing: Optional[object] = None):
        self._vpn_routing = vpn_routing
        self._service: Optional[VpnBypassService] = None
        self._lock = threading.Lock()
        events.subscribe(GroupDeleted, self._on_group_deleted)

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[VpnBypassService]:
        """The unlocked session's service (None while locked)."""
        return self._service

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self.service)

    def on_unlock(self, ctx: UnlockContext) -> None:
        svc = VpnBypassService(
            build_router_adapter(ctx.router),
            ConfigBypassStore(sm.config_store),
            GroupIpsets(self._vpn_routing),
        )
        with self._lock:
            self._service = svc
        try:
            svc.reapply_all()
        except Exception as e:
            log.warning(f"VPN bypass reapply on unlock failed: {e}")

    def on_lock(self) -> None:
        with self._lock:
            self._service = None

    # ── Reactions ────────────────────────────────────────────────────────

    def _on_group_deleted(self, event: GroupDeleted) -> None:
        svc = self._service
        if svc is not None:
            svc.on_group_deleted(event.group_id)
