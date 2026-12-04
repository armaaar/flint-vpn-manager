"""Attribution rules: which domain did a connection belong to?

A device asks DNS for ``www.example.com``, gets ``198.51.100.7``, then
connects to ``198.51.100.7``. ``AnswerIndex`` remembers the latest answer
per (device, IP) and per IP network-wide; a connection takes the device's
own answer first, then anyone's, else stays "IP only" (DoH, Private DNS
and hard-coded IPs never pass through the router's DNS).
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Optional

# An answer older than this no longer explains a new connection.
ANSWER_TTL = timedelta(hours=6)
# Answers logged slightly after the connection (same second, clock jitter).
ANSWER_SLACK = timedelta(seconds=5)
MAX_ENTRIES = 200_000


class AnswerIndex:
    def __init__(self):
        self._by_device: dict[tuple[str, str], tuple[str, datetime]] = {}
        self._by_ip: dict[str, tuple[str, datetime]] = {}

    def __len__(self) -> int:
        return len(self._by_ip)

    def add(self, mac: Optional[str], ip: str, domain: str, ts: datetime) -> None:
        ip = ip.lower()
        cur = self._by_ip.get(ip)
        if cur is None or cur[1] <= ts:
            self._by_ip[ip] = (domain, ts)
        if mac:
            cur = self._by_device.get((mac, ip))
            if cur is None or cur[1] <= ts:
                self._by_device[(mac, ip)] = (domain, ts)

    def lookup(self, mac: Optional[str], ip: str, at: datetime) -> Optional[str]:
        ip = ip.lower()
        for hit in ((self._by_device.get((mac, ip)) if mac else None), self._by_ip.get(ip)):
            if hit and hit[1] - ANSWER_SLACK <= at and at - hit[1] <= ANSWER_TTL:
                return hit[0]
        return None

    def evict_before(self, cutoff: datetime) -> None:
        self._by_ip = {k: v for k, v in self._by_ip.items() if v[1] >= cutoff}
        self._by_device = {k: v for k, v in self._by_device.items() if v[1] >= cutoff}
        if len(self._by_ip) > MAX_ENTRIES:
            keep = sorted(self._by_ip.items(), key=lambda kv: kv[1][1])[-MAX_ENTRIES:]
            self._by_ip = dict(keep)


def is_internet_destination(ip: str) -> bool:
    """Only traffic leaving to the internet counts (no LAN↔LAN, router, multicast, CGNAT)."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def split_vpn_slot(reply_dst: Optional[str]) -> Optional[int]:
    """Split-VPN traffic is NATed to the slot's veth address 10.250.<N>.x."""
    if not reply_dst:
        return None
    try:
        addr = ipaddress.ip_address(reply_dst)
    except ValueError:
        return None
    if addr.version == 4 and addr in ipaddress.ip_network("10.250.0.0/16"):
        return int(str(addr).split(".")[2])
    return None
