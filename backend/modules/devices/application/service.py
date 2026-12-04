"""Devices use cases: the live device list (5s cache), labels, reserved IPs,
and raw discovery reads for other modules."""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from modules.devices.application.ports import AssignmentSource, DeviceRouter, NetworkSource
from modules.devices.domain import devices as dd

log = logging.getLogger("flintvpn")

CACHE_TTL = 5.0


class DevicesService:
    def __init__(self, router: DeviceRouter, assignments: AssignmentSource,
                 networks: NetworkSource, clock: Callable[[], float] = time.monotonic):
        self._router = router
        self._assignments = assignments
        self._networks = networks
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: tuple[float, list] | None = None

    # ── Device list ──────────────────────────────────────────────────────

    def list_devices(self) -> list[dict]:
        """Cached for 5s to throttle SSH calls (the SSE tick invalidates)."""
        with self._lock:
            if self._cache and self._clock() - self._cache[0] < CACHE_TTL:
                return self._cache[1]
        data = self.build_live()           # outside the lock: SSH calls
        with self._lock:
            self._cache = (self._clock(), data)
        return data

    def invalidate(self) -> None:
        with self._lock:
            self._cache = None

    def build_live(self) -> list[dict]:
        leases = self._read(self._router.get_dhcp_leases, [])
        details = self._read(self._router.get_client_details, {})
        static = self._read(self._router.get_static_leases, [])
        ndp = self._read(self._router.get_ndp_neighbors, {})
        assignments = self._read(self._assignments, {})
        nets = self._read(self._networks, [])
        ips = [l.get("ip", "") for l in leases]
        if nets:
            ips += [e.get("ip", "") for e in self._read(self._router.get_arp_entries, [])]
        return dd.compose(leases, details, static, ndp, assignments, dd.network_map(nets, ips))

    # ── Per-device settings ──────────────────────────────────────────────

    def set_label(self, mac: str, label: str, device_class: str = "") -> None:
        self._router.set_label(dd.validate_mac(mac), label, device_class)
        self.invalidate()

    def reserve_ip(self, mac: str, ip: str) -> None:
        """Static DHCP lease (replaces any existing lease for the MAC)."""
        self._router.set_static_lease(dd.validate_mac(mac), dd.validate_ipv4(ip))
        self.invalidate()

    def release_ip(self, mac: str) -> None:
        self._router.remove_static_lease(dd.validate_mac(mac))
        self.invalidate()

    # ── Raw reads (public API for other modules) ─────────────────────────

    def get_dhcp_leases(self) -> list[dict]:
        return self._router.get_dhcp_leases()

    def get_client_details(self) -> dict:
        return self._router.get_client_details()

    def get_arp_entries(self) -> list[dict]:
        return self._router.get_arp_entries()

    # ── Internal ─────────────────────────────────────────────────────────

    @staticmethod
    def _read(fn, default):
        try:
            return fn()
        except Exception as e:
            log.debug(f"Device list source {getattr(fn, '__name__', fn)} failed: {e}")
            return default
