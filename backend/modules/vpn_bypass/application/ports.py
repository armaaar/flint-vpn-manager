"""Ports of the VPN bypass module."""

from __future__ import annotations

from typing import Callable, Protocol


class BypassRouter(Protocol):
    """Router side: FVPN_BYPASS chain, ipsets, table 1008, dnsmasq ipset= lines."""

    def apply_all(self, exceptions: list[dict], group_ipsets: dict[str, str]) -> None: ...
    def check_dnsmasq_full(self) -> bool: ...
    def install_dnsmasq_full(self) -> str: ...


class BypassStore(Protocol):
    """The ``vpn_bypass`` section of config.json (locked read-modify-write)."""

    def read(self) -> dict: ...
    def mutate(self, fn: Callable[[dict], object]) -> dict: ...


# group_id → MAC ipset name of that group (owned by vpn_routing)
GroupIpsets = Callable[[], dict[str, str]]
