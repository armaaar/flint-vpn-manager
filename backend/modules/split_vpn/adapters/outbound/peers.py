"""Other modules' public APIs, adapted to this module's ports."""

from __future__ import annotations

from typing import Optional


class VpnRoutingGroups:
    """``GroupDirectory`` over VPN routing's public API."""

    def __init__(self, vpn_routing: Optional[object]):
        self._vpn = vpn_routing

    def groups(self) -> dict[str, dict]:
        return self._vpn.groups_by_id() if self._vpn else {}

    def ipsets(self) -> dict[str, str]:
        return self._vpn.group_ipsets() if self._vpn else {}

    def members(self) -> dict[str, str]:
        return self._vpn.device_assignments() if self._vpn else {}

    def dnsmasq_ifaces(self) -> dict[str, str]:
        return self._vpn.dnsmasq_ifaces() if self._vpn else {}
