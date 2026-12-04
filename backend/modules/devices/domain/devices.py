"""Pure device-list rules: merge the router's views of a device into one
record, map IPs to LAN networks, validate inputs.

Nothing here is cached on disk — hostname / IP / online / class / label /
speeds are read live from the router every time.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def validate_mac(mac: str) -> str:
    m = str(mac or "").strip().lower().replace("-", ":")
    if not _MAC_RE.match(m):
        raise ValueError(f"Invalid MAC address: {mac}")
    return m


def validate_ipv4(ip: str) -> str:
    try:
        return str(ipaddress.IPv4Address(ip))
    except ValueError:
        raise ValueError(f"Invalid IPv4 address: {ip}")


def default_device(mac: str, group_id: Optional[str] = None) -> dict:
    return {
        "mac": mac, "ip": "", "hostname": "", "label": "",
        "device_class": "", "profile_id": group_id, "router_online": False,
        "iface": "", "rx_speed": 0, "tx_speed": 0, "total_rx": 0,
        "total_tx": 0, "signal_dbm": None, "link_speed_mbps": None,
        "reserved_ip": None,
    }


def network_map(networks: list[dict], ips: Iterable[str]) -> dict[str, dict]:
    """ip → {label, zone} for every IP inside a LAN network's subnet."""
    subnets = []
    for n in networks:
        subnet = n.get("subnet", "")
        if not subnet:
            continue
        try:
            net = ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            continue
        label = " / ".join(s["name"] for s in n.get("ssids", []) if s.get("name")) or n.get("zone", "")
        subnets.append((net, label, n.get("id", "")))
    out: dict[str, dict] = {}
    for ip_str in ips:
        if not ip_str or ip_str in out:
            continue
        try:
            ip = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        for net, label, zone in subnets:
            if ip in net:
                out[ip_str] = {"label": label, "zone": zone}
                break
    return out


def compose(leases: list[dict], details: dict, static_leases: list[dict],
            ndp: dict[str, list[str]], assignments: dict[str, str],
            networks: dict[str, dict]) -> list[dict]:
    """One record per MAC, sorted.

    Sources: DHCP leases (ip, hostname), gl-clients (online, class, alias =
    label, speeds, counters, iface), NDP (IPv6), static leases (reserved IP),
    group assignments, and ip → network. Display name: label > hostname > MAC.
    """
    reserved = {l["mac"]: l for l in static_leases}
    devices: dict[str, dict] = {}
    for lease in leases:
        mac = lease["mac"].lower()
        d = default_device(mac, assignments.get(mac))
        d["ip"] = lease.get("ip", "")
        d["hostname"] = lease.get("hostname", "")
        devices[mac] = d

    for mac, info in details.items():
        mac = mac.lower()
        d = devices.setdefault(mac, default_device(mac, assignments.get(mac)))
        d["router_online"] = bool(info.get("online", False))
        d["device_class"] = info.get("device_class", "")
        d["label"] = info.get("alias", "")
        d["rx_speed"] = info.get("rx_speed", 0)
        d["tx_speed"] = info.get("tx_speed", 0)
        d["total_rx"] = info.get("total_rx", 0)
        d["total_tx"] = info.get("total_tx", 0)
        d["signal_dbm"] = info.get("signal_dbm")
        d["link_speed_mbps"] = info.get("link_speed_mbps")
        d["iface"] = info.get("iface", "")
        if info.get("online_time"):
            d["_online_time"] = int(info["online_time"])
        if info.get("ip") and not d.get("ip"):
            d["ip"] = info["ip"]
        # gl-clients 'name' (mDNS) names devices not in the DHCP leases
        if not d.get("hostname") and info.get("name"):
            d["hostname"] = info["name"]

    for mac, addrs in ndp.items():
        mac = mac.lower()
        d = devices.setdefault(mac, default_device(mac, assignments.get(mac)))
        d["ipv6_addresses"] = addrs

    # assigned on the router but never seen (e.g. assigned over SSH)
    for mac, gid in assignments.items():
        if mac not in devices:
            devices[mac] = default_device(mac, gid)

    out = []
    for mac, d in sorted(devices.items()):
        d["display_name"] = d.get("label") or d.get("hostname") or mac
        ot = d.pop("_online_time", None)
        d["last_seen"] = datetime.fromtimestamp(ot, tz=timezone.utc).isoformat() if ot else None
        net = networks.get(d.get("ip", ""), {})
        d["network"] = net.get("label", "")
        d["network_zone"] = net.get("zone", "")
        d["reserved_ip"] = reserved.get(mac, {}).get("ip") or None
        out.append(d)
    return out
