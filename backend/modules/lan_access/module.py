"""LAN access module — public API and wiring.

LAN networks (SSIDs + bridge + fw3 zone + DHCP), cross-network zone
forwardings, WiFi isolation, per-network IPv6, and per-device exceptions
(iptables, plus the priority-50 LAN-destined ip-rule override). See
``CLAUDE.md``.
"""

from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

from modules.lan_access.adapters.inbound.http import create_blueprint
from modules.lan_access.adapters.outbound import legacy_bridges
from modules.lan_access.adapters.outbound.config_store import ConfigLanStore
from modules.lan_access.adapters.outbound.peers import ModuleDevices
from modules.lan_access.adapters.outbound.router_lan_access import RouterLanAccess
from modules.lan_access.application.service import LanAccessService
from shared.events import EventBus, NetworksChanged
from shared.events import bus as default_bus
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")


def build_router_adapter(router) -> RouterLanAccess:
    """The router adapter over a ``RouterAPI`` hub's tools. Also what
    ``RouterAPI.lan_access`` returns for legacy readers of ``get_networks()``."""
    return RouterLanAccess(router.uci, router.iptables, router.service_ctl, router,
                           ip6tables=router.ip6tables)


class LanAccessModule:
    name = "lan_access"

    def __init__(self, devices_service: Callable[[], Optional[object]] = lambda: None,
                 events: EventBus = default_bus):
        self._devices_service = devices_service
        self._events = events
        self._service: Optional[LanAccessService] = None
        self._lock = threading.Lock()

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[LanAccessService]:
        """The unlocked session's service (None while locked)."""
        return self._service

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self.service)

    def on_unlock(self, ctx: UnlockContext) -> None:
        svc = LanAccessService(
            ctx.router.lan_access,
            ConfigLanStore(legacy_bridges.config_store),
            ModuleDevices(self._devices_service),
            legacy_bridges.mdns(ctx.router),
            on_networks_changed=lambda: self._events.publish(NetworksChanged()),
        )
        with self._lock:
            self._service = svc
        try:
            svc.reapply_all()
        except Exception as e:
            log.warning(f"LAN access reapply on unlock failed: {e}")

    def on_lock(self) -> None:
        with self._lock:
            self._service = None
