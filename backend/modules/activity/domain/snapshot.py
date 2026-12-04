"""Parsers for the device snapshots carried in every chunk.

Every chunk carries the router's view *at the time it was written*: the
neighbour table, DHCP leases and gl-clients. IP→MAC attribution uses these
— not the live state when the app ingests — so catching up after the app
was down attributes old traffic to whoever held the IP back then
(incl. IPv6 privacy addresses and static IPs, which DHCP leases miss).
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional

from modules.activity.domain.model import PresenceSample, normalize_mac


def parse_neigh(lines: list[str]) -> dict[str, str]:
    """``ip neigh show`` → {ip: mac}, LAN bridges only (``dev br-*``)."""
    out: dict[str, str] = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 5 or "lladdr" not in parts:
            continue
        try:
            dev = parts[parts.index("dev") + 1]
            mac = normalize_mac(parts[parts.index("lladdr") + 1])
        except (ValueError, IndexError):
            continue
        if dev.startswith("br-"):
            out[parts[0].lower()] = mac
    return out


# Neighbour states that mean "answered recently". STALE only means nobody
# asked lately (idle phones sit there for hours) — not proof of absence.
_ONLINE_STATES = frozenset({"REACHABLE", "DELAY", "PROBE", "PERMANENT"})


def parse_neigh_presence(lines: list[str]) -> dict[str, tuple[Optional[str], str, bool]]:
    """``ip neigh show`` → {mac: (ip, bridge, online)}, LAN bridges only.

    A MAC with several addresses (IPv4 + IPv6 privacy) is online if any entry
    is; the IPv4 address is preferred as its ``ip``.
    """
    out: dict[str, tuple[Optional[str], str, bool]] = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 5 or "lladdr" not in parts:
            continue
        try:
            dev = parts[parts.index("dev") + 1]
            mac = normalize_mac(parts[parts.index("lladdr") + 1])
        except (ValueError, IndexError):
            continue
        if not dev.startswith("br-"):
            continue
        ip = parts[0].lower()
        online = parts[-1] in _ONLINE_STATES
        prev = out.get(mac)
        if prev is None:
            out[mac] = (ip, dev, online)
            continue
        keep_ip = prev[0] if prev[0] and ":" not in prev[0] else ip
        out[mac] = (keep_ip, prev[1], prev[2] or online)
    return out


def parse_leases(lines: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """/tmp/dhcp.leases → ({ip: mac}, {mac: hostname})."""
    ip_mac: dict[str, str] = {}
    names: dict[str, str] = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            mac = normalize_mac(parts[1])
        except ValueError:
            continue
        ip_mac[parts[2].lower()] = mac
        if parts[3] != "*":
            names[mac] = parts[3]
    return ip_mac, names


def parse_gl_clients(raw: str, ts: datetime) -> list[PresenceSample]:
    """``ubus call gl-clients list`` JSON → presence/usage samples."""
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return []
    clients = data.get("clients") or {}
    samples = []
    for key, c in clients.items():
        try:
            mac = normalize_mac(c.get("mac") or key)
        except ValueError:
            continue
        samples.append(PresenceSample(
            ts=ts,
            mac=mac,
            ip=c.get("ip") or None,
            online=bool(c.get("online")),
            iface=c.get("iface") or None,
            total_rx=_int(c.get("total_rx")),
            total_tx=_int(c.get("total_tx")),
            name=c.get("name") or None,
        ))
    return samples


def _int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def ip_to_mac_map(neigh: list[str], leases: list[str], clients: list[PresenceSample]) -> dict[str, str]:
    """Merge the chunk's sources: gl-clients < leases < neighbour table."""
    out: dict[str, str] = {}
    for s in clients:
        if s.ip:
            out[s.ip.lower()] = s.mac
    lease_ips, _ = parse_leases(leases)
    out.update(lease_ips)
    out.update(parse_neigh(neigh))
    return out


def parse_addrs(lines: list[str]) -> dict[str, str]:
    r"""``ip -o addr show`` → {address: interface}.

    ``5: wgclient1    inet 10.2.0.2/32 scope global wgclient1\ ...``
    """
    out: dict[str, str] = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[2] not in ("inet", "inet6"):
            continue
        ifname = parts[1].split("@")[0]
        out[parts[3].split("/")[0].lower()] = ifname
    return out
