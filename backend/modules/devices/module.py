"""Devices module — public API and wiring.

The live device list (DHCP leases + gl-clients + NDP + static leases + group
assignment + LAN network), labels (gl-client alias/class) and reserved IPs
(DHCP static leases). Assigning a device to a group belongs to VPN routing.
See ``CLAUDE.md``.
"""

from __future__ import annotations

import threading
from typing import Callable, Optional

from modules.devices.adapters.inbound.http import create_blueprint
from modules.devices.adapters.outbound.legacy_bridges import LegacyAssignments
from modules.devices.adapters.outbound.peers import LanNetworks
from modules.devices.adapters.outbound.router_devices import RouterDeviceInventory
from modules.devices.application.service import DevicesService
from shared.events import AssignmentChanged, EventBus, GroupDeleted
from shared.events import bus as default_bus
from shared.module import UnlockContext


def build_inventory(uci, iproute, service_ctl, ssh) -> RouterDeviceInventory:
    """The router adapter from explicit tools (legacy ``RouterDevices``)."""
    return RouterDeviceInventory(uci, iproute, service_ctl, ssh)


def build_router_adapter(router) -> RouterDeviceInventory:
    """The router adapter over a ``RouterAPI`` hub's tools."""
    return build_inventory(router.uci, router.iproute, router.service_ctl, router)


class DevicesModule:
    name = "devices"

    def __init__(self, lan_service: Callable[[], Optional[object]] = lambda: None,
                 events: EventBus = default_bus):
        self._lan_service = lan_service
        self._events = events
        self._service: Optional[DevicesService] = None
        self._lock = threading.Lock()
        events.subscribe(AssignmentChanged, lambda _e: self._invalidate())
        events.subscribe(GroupDeleted, lambda _e: self._invalidate())

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[DevicesService]:
        """The unlocked session's service (None while locked)."""
        return self._service

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self.service)

    def on_unlock(self, ctx: UnlockContext) -> None:
        svc = DevicesService(
            build_router_adapter(ctx.router),
            LegacyAssignments(ctx.bridges["legacy_registry"]),
            LanNetworks(self._lan_service),
        )
        with self._lock:
            self._service = svc

    def on_lock(self) -> None:
        with self._lock:
            self._service = None

    def _invalidate(self) -> None:
        svc = self._service
        if svc is not None:
            svc.invalidate()
