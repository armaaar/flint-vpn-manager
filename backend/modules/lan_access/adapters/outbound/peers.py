"""Other modules' public APIs, adapted to this module's ports."""

from __future__ import annotations

from typing import Callable, Optional


class ModuleDevices:
    """``DeviceSource`` over the devices module's service (looked up lazily;
    None while locked → nothing on the LAN)."""

    def __init__(self, devices_service: Callable[[], Optional[object]]):
        self._svc = devices_service

    def _call(self, name: str, default):
        svc = self._svc()
        return getattr(svc, name)() if svc is not None else default

    def get_dhcp_leases(self) -> list[dict]:
        return self._call("get_dhcp_leases", [])

    def get_client_details(self) -> dict:
        return self._call("get_client_details", {})

    def get_arp_entries(self) -> list[dict]:
        return self._call("get_arp_entries", [])
