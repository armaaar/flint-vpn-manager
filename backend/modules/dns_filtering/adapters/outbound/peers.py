"""Other modules' public APIs, adapted to this module's ports."""

from __future__ import annotations

from typing import Optional


class AdblockTargets:
    """``FilterTargets``: the dnsmasq instances serving groups with
    ``adblock`` on, from VPN routing (``groups_by_id``, ``dnsmasq_ifaces``)."""

    def __init__(self, vpn_routing: Optional[object]):
        self._vpn = vpn_routing

    def __call__(self) -> set[str]:
        if self._vpn is None:
            return set()
        wanted = {gid for gid, g in self._vpn.groups_by_id().items() if g.get("adblock")}
        if not wanted:
            return set()
        return {iface for gid, iface in self._vpn.dnsmasq_ifaces().items() if gid in wanted}
