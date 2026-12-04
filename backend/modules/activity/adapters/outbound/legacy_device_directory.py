"""DeviceDirectory over the peer modules + one TEMPORARY legacy bridge.

Devices come from the devices module (``list_devices``), LAN networks from
the lan_access module (``get_networks``) — both passed in as callables by
the composition root. Groups still come from the legacy
``VPNService.build_profile_list``; replace that with the ``vpn_routing``
module API when it migrates, then rename this adapter.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from modules.activity.application.ports import GroupInfo, NetworkInfo
from modules.activity.domain.model import normalize_mac

log = logging.getLogger("flintvpn")

SLOW_TTL = 300.0      # groups / networks change rarely; build_profile_list is heavy


def egress_for(profile: dict) -> Optional[str]:
    t = profile.get("type")
    if t == "vpn":
        ri = profile.get("router_info") or {}
        tunnel = ri.get("tunnel_name") or ri.get("rule_name") or profile.get("id")
        return f"vpn:{tunnel}"
    if t == "no_vpn":
        return "wan"
    if t == "no_internet":
        return "blocked"
    return None


class LegacyDeviceDirectory:
    def __init__(self, registry, devices: Callable[[], list[dict]],
                 networks: Callable[[], list[dict]],
                 clock: Callable[[], float] = time.monotonic):
        self._registry = registry
        self._list_devices = devices
        self._list_networks = networks
        self._clock = clock
        self._lock = threading.Lock()
        self._slow: dict[str, tuple[float, object]] = {}

    def _service(self):
        return self._registry.get_service()

    def _cached(self, key: str, build):
        with self._lock:
            hit = self._slow.get(key)
            if hit and self._clock() - hit[0] < SLOW_TTL:
                return hit[1]
        value = build()
        with self._lock:
            self._slow[key] = (self._clock(), value)
        return value

    def _devices(self) -> list[dict]:
        return self._list_devices()

    def current_groups(self) -> dict[str, Optional[str]]:
        out = {}
        for d in self._devices():
            mac = normalize_mac(d.get("mac", ""))
            if mac:
                out[mac] = d.get("profile_id")
        return out

    def names(self) -> dict[str, str]:
        out = {}
        for d in self._devices():
            mac = normalize_mac(d.get("mac", ""))
            name = d.get("display_name") or d.get("label") or d.get("hostname")
            if mac and name and name != d.get("mac"):
                out[mac] = name
        return out

    def groups(self) -> list[GroupInfo]:
        def build():
            return [
                GroupInfo(id=p["id"], name=p.get("name") or p["id"], type=p.get("type", ""),
                          egress=egress_for(p), color=p.get("color"), icon=p.get("icon"))
                for p in self._service().build_profile_list() if p.get("id")
            ]
        return self._cached("groups", build)

    def networks(self) -> list[NetworkInfo]:
        def build():
            out = []
            for n in self._list_networks():
                zone = n.get("id") or n.get("zone")
                if not zone:
                    continue
                label = " / ".join(s["name"] for s in n.get("ssids", []) if s.get("name")) or zone
                cidrs = tuple(c for c in (n.get("subnet"),) if c)
                out.append(NetworkInfo(zone=zone, name=label, cidrs=cidrs))
            return out
        return self._cached("networks", build)
