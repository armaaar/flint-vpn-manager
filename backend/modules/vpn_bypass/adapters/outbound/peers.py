"""Other modules' public APIs, adapted to this module's ports."""

from __future__ import annotations

from typing import Optional


class GroupIpsets:
    """group id → MAC ipset, from VPN routing (``group_ipsets()``)."""

    def __init__(self, vpn_routing: Optional[object]):
        self._vpn = vpn_routing

    def __call__(self) -> dict[str, str]:
        return self._vpn.group_ipsets() if self._vpn is not None else {}
