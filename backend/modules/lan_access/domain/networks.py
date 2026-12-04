"""Pure LAN-access rules: access matrix, zone ids, subnets, exceptions.

A *network* here is the dict the router adapter returns from
``get_networks()`` (``id``, ``zone``, ``subnet``, ``ssids``, …). Exceptions
and rules are the plain dicts stored in config.json's ``lan_access`` section.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Iterable, Optional

ZONE_PREFIX = "fvpn_"
# fw3 zone names are limited to 11 chars; zone name = "fvpn_" + id → max 6.
_MAX_ID = 6


# ── Networks ─────────────────────────────────────────────────────────────────

def find(networks: list[dict], zone_id: str) -> Optional[dict]:
    return next((n for n in networks if n.get("id") == zone_id), None)


def require(networks: list[dict], zone_id: str) -> dict:
    net = find(networks, zone_id)
    if not net:
        raise ValueError(f"Network '{zone_id}' not found")
    return net


def wifi_sections(network: dict) -> list[str]:
    return [s["section"] for s in network.get("ssids", []) if s.get("section")]


def subnet_of(network: Optional[dict]) -> Optional[ipaddress.IPv4Network]:
    if not network or not network.get("subnet"):
        return None
    try:
        return ipaddress.IPv4Network(network["subnet"], strict=False)
    except ValueError:
        return None


def access_matrix(networks: list[dict], forwardings: list[dict]) -> list[dict]:
    """Every ordered (src, dest) pair of networks with ``allowed`` = a zone
    forwarding exists on the router."""
    ids = [n["id"] for n in networks]
    fwd = {(f["src"], f["dest"]) for f in forwardings}
    return [{"src_zone": s, "dest_zone": d, "allowed": (s, d) in fwd}
            for s in ids for d in ids if s != d]


def validate_new_network(data: dict) -> tuple[str, str, bool]:
    name = (data.get("name") or "").strip()
    password = (data.get("password") or "").strip()
    if not name:
        raise ValueError("Network name is required")
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    return name, password, data.get("isolation", True)


def new_zone_id(name: str, existing_ids: Iterable[str]) -> str:
    """A unique short id (without the ``fvpn_`` prefix) for a new network."""
    zone_id = re.sub(r"[^a-z0-9]", "_", name.lower()).strip("_")[:_MAX_ID]
    if not zone_id:
        raise ValueError("Network name must contain at least one alphanumeric character")
    existing = set(existing_ids)
    base, n = zone_id, 1
    while f"{ZONE_PREFIX}{zone_id}" in existing:
        suffix = str(n)
        zone_id = base[:_MAX_ID - len(suffix)] + suffix
        n += 1
    return zone_id


def pick_subnet(networks: list[dict]) -> str:
    """The gateway IP of the next free ``192.168.N.0/24`` (N ≥ 10)."""
    used = set()
    for n in networks:
        net = subnet_of(n)
        if net is not None:
            used.add(int(net.network_address.packed[2]))
    for i in range(10, 255):
        if i not in used:
            return f"192.168.{i}.1"
    raise ValueError("No available subnets")


def app_network_ids(networks: list[dict], extra: Iterable[str] = (),
                    exclude: Optional[str] = None) -> list[str]:
    """Ids of app-created networks (``fvpn_*``), for GL's VPN source list."""
    ids = [n["id"] for n in networks
           if str(n.get("id", "")).startswith(ZONE_PREFIX) and n["id"] != exclude]
    for e in extra:
        if e not in ids:
            ids.append(e)
    return ids


def enable_target(zone_id: str) -> str:
    """The ``network`` UCI section toggled with a network's SSIDs."""
    if zone_id.startswith(ZONE_PREFIX):
        return zone_id
    return "guest" if zone_id == "guest" else ""


_WIFI_KEYS = ("ssid", "key", "encryption", "hidden", "isolate", "disabled")


def wifi_settings(ssid_update: dict) -> dict:
    return {k: ssid_update[k] for k in _WIFI_KEYS if k in ssid_update}


# ── Addresses ────────────────────────────────────────────────────────────────

def within(value: str, subnet: ipaddress.IPv4Network) -> bool:
    """Is *value* (an IP or a CIDR) inside *subnet*?"""
    if not value:
        return False
    try:
        if "/" in value:
            return ipaddress.IPv4Network(value, strict=False).subnet_of(subnet)
        return ipaddress.IPv4Address(value) in subnet
    except ValueError:
        return False


def zone_of(value: str, networks: list[dict]) -> str:
    """The network id an IP (or a network's exact subnet) belongs to, or ''."""
    for n in networks:
        subnet_str = n.get("subnet", "")
        net = subnet_of(n)
        if net is None:
            continue
        if value == subnet_str:
            return n["id"]
        if "/" not in value:
            try:
                if ipaddress.IPv4Address(value) in net:
                    return n["id"]
            except ValueError:
                continue
    return ""


def devices_in(subnet: ipaddress.IPv4Network, leases: list[dict],
               details: dict, arp: list[dict]) -> list[dict]:
    """Devices of a network: DHCP leases in the subnet, then ARP entries
    (static-IP devices without a lease)."""
    def in_net(ip: str) -> bool:
        try:
            return ipaddress.IPv4Address(ip) in subnet
        except ValueError:
            return False

    seen: set[str] = set()
    out = []
    for lease in leases:
        if not in_net(lease["ip"]):
            continue
        mac = lease["mac"].lower()
        seen.add(mac)
        c = details.get(mac, {})
        out.append({
            "mac": mac, "ip": lease["ip"], "hostname": lease.get("hostname", ""),
            "display_name": c.get("alias") or c.get("name") or lease.get("hostname") or mac,
            "online": c.get("online", False), "iface": c.get("iface", ""),
        })
    for entry in arp:
        mac = entry["mac"].lower()
        if mac in seen or not in_net(entry["ip"]):
            continue
        seen.add(mac)
        c = details.get(mac, {})
        out.append({
            "mac": mac, "ip": entry["ip"], "hostname": "",
            "display_name": c.get("alias") or c.get("name") or mac,
            "online": entry.get("reachable", False), "iface": c.get("iface", ""),
        })
    return out


# ── Exceptions and rules (config.json ``lan_access``) ────────────────────────

def new_exception(data: dict, networks: list[dict]) -> dict:
    exc = {
        "id": f"exc_{uuid.uuid4().hex[:8]}",
        "from_ip": data.get("from_ip", ""),
        "to_ip": data.get("to_ip", ""),
        "direction": data.get("direction", "both"),
    }
    if not exc["from_ip"] or not exc["to_ip"]:
        raise ValueError("from_ip and to_ip are required")
    # Same-network exceptions are useless — traffic stays within the bridge.
    a, b = zone_of(exc["from_ip"], networks), zone_of(exc["to_ip"], networks)
    if a and b and a == b:
        raise ValueError("Exceptions only apply between different networks")
    return exc


def drop_zone(la: dict, zone_id: str, subnet: Optional[ipaddress.IPv4Network]) -> None:
    """Remove rules naming a deleted zone and exceptions inside its subnet."""
    la["rules"] = [r for r in la.get("rules", [])
                   if r.get("src_zone") != zone_id and r.get("dest_zone") != zone_id]
    if subnet is not None:
        la["exceptions"] = [
            e for e in la.get("exceptions", [])
            if not (within(e.get("from_ip", ""), subnet) or within(e.get("to_ip", ""), subnet))
        ]
    else:
        la["exceptions"] = list(la.get("exceptions", []))


def prune_stale(la: dict, networks: list[dict]) -> list[str]:
    """Drop exceptions whose IPs fall outside every current subnet and rules
    naming zones that no longer exist (e.g. after a router swap). Mutates
    *la*; returns a log line per removal.

    Either side of an exception may be a single IP or a CIDR ("entire
    network ↔ printer") — both must sit inside a known subnet.
    """
    removed: list[str] = []
    subnets = [s for s in (subnet_of(n) for n in networks) if s is not None]
    zones = {z for n in networks for z in (n.get("zone"), n.get("id")) if z}

    if subnets:
        keep = []
        for exc in la.get("exceptions", []):
            f, t = exc.get("from_ip", ""), exc.get("to_ip", "")
            if any(within(f, s) for s in subnets) and any(within(t, s) for s in subnets):
                keep.append(exc)
            else:
                removed.append(f"exception {exc.get('id', '?')} ({f} -> {t})")
        if len(keep) != len(la.get("exceptions", [])):
            la["exceptions"] = keep

    if zones:
        rules = la.get("rules", [])
        keep_rules = [r for r in rules
                      if _rule_end(r, "src") in zones and _rule_end(r, "dest") in zones]
        for r in rules:
            if r not in keep_rules:
                removed.append(f"rule {_rule_end(r, 'src')} -> {_rule_end(r, 'dest')}")
        if len(keep_rules) != len(rules):
            la["rules"] = keep_rules
    return removed


def _rule_end(rule: dict, end: str) -> str:
    # Saved rules use ``src_zone``/``dest_zone``; very old ones ``src``/``dest``.
    return rule.get(f"{end}_zone") or rule.get(end, "")
