"""Pure rules for split-VPN records (config.json ``split_vpns.vpns``):
defaults, slot allocation, field validation, pushed-route filtering, the
connected test and the routing instance handed to the router."""

from __future__ import annotations

import re
import uuid
from typing import Callable, Iterable

from modules.split_vpn.domain.constants import (
    SPLITVPN_DEFAULT_PORTS, SPLITVPN_MAX, SPLITVPN_TYPES,
)
from modules.split_vpn.domain.settings import (
    _SAFE_DOMAIN_RE, build_client_toml, build_nx_conf, normalize_cidr, normalize_fingerprint,
)

EDITABLE = ("name", "server", "port", "tunnel_mode", "username", "group_ids",
            "domains", "cidrs", "use_pushed_routes", "enabled", "auto_connect", "secret_ref",
            "connect_mode", "presence_macs", "presence_grace_min", "yield_to_device_tunnel",
            "login_domain", "cert_sha256")
CONNECT_MODES = ("always", "presence")
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_SECRET_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# Pushed routes broader than this are never routed: tunnel-all servers push
# 0.0.0.0/1 + 128.0.0.0/1, which would divert the groups' entire traffic.
MIN_PUSHED_PREFIX = 8
_CONNECTED_STATES = {"CONNECTED", "ESTABLISHED", "UP", "ONLINE"}
_DOWN_STATES = {"DOWN", "DISCONNECTED", "CONNECTING", "RECONNECTING", "UNKNOWN"}


def new_vpn(vpns: list[dict], vpn_type: str) -> dict:
    """A record with defaults in the first free slot."""
    used = {v["slot"] for v in vpns}
    free = [s for s in range(SPLITVPN_MAX) if s not in used]
    if not free:
        raise ValueError(f"At most {SPLITVPN_MAX} split VPNs are supported")
    if vpn_type not in SPLITVPN_TYPES:
        raise ValueError(f"Unsupported VPN type: {vpn_type}")
    return {
        "id": f"sv_{uuid.uuid4().hex[:8]}",
        "type": vpn_type,
        "slot": free[0],
        "name": "",
        "server": "",
        "port": SPLITVPN_DEFAULT_PORTS[vpn_type],
        "tunnel_mode": "TCP",
        "username": "",
        "group_ids": [],
        "domains": [],
        "cidrs": [],
        "use_pushed_routes": True,
        "enabled": True,
        "auto_connect": True,
        "secret_ref": None,
        "connect_mode": "always",
        "presence_macs": [],
        "presence_grace_min": 5,
        "yield_to_device_tunnel": True,
        "login_domain": "",
        "cert_sha256": "",
        "pushed_routes": [],
        "pushed_dns": [],
    }


def apply_fields(vpn: dict, data: dict, validate_groups: Callable[[list], list[str]]) -> None:
    """Copy editable fields from *data* and normalise/validate the record in
    place. Raises ValueError with a user-facing message."""
    for key in EDITABLE:
        if key in data:
            vpn[key] = data[key]
    vpn["name"] = str(vpn.get("name", "")).strip()[:64]
    vpn["username"] = str(vpn.get("username") or "").strip()
    ref = str(vpn.get("secret_ref") or "").strip()
    if ref and not _SECRET_REF_RE.match(ref):
        raise ValueError("SOPS secret reference may only contain letters, digits, '_' and '-'")
    vpn["secret_ref"] = ref or None
    vpn_type = vpn.get("type") or "barracuda"
    vpn["server"] = str(vpn.get("server", "")).strip()
    vpn["tunnel_mode"] = str(vpn.get("tunnel_mode") or "TCP").upper()
    vpn["port"] = int(vpn.get("port") or SPLITVPN_DEFAULT_PORTS.get(vpn_type, 691))
    vpn["login_domain"] = str(vpn.get("login_domain") or "").strip()
    pin = normalize_fingerprint(vpn.get("cert_sha256") or "")
    if pin is None:
        raise ValueError("Certificate pin must be a SHA-256 fingerprint (64 hex digits)")
    vpn["cert_sha256"] = pin
    if not vpn["name"]:
        raise ValueError("name is required")
    if not vpn["username"] and not vpn["secret_ref"]:
        raise ValueError("username is required")
    # validates server / port / mode (Barracuda) or domain / pin (NetExtender)
    build_nx_conf(vpn) if vpn_type == "netextender" else build_client_toml(vpn)
    vpn["group_ids"] = validate_groups(vpn.get("group_ids") or [])
    vpn["domains"] = _domains(vpn.get("domains") or [])
    vpn["cidrs"] = _cidrs(vpn.get("cidrs") or [])
    vpn["use_pushed_routes"] = bool(vpn.get("use_pushed_routes", True))
    vpn["enabled"] = bool(vpn.get("enabled", True))
    vpn["auto_connect"] = bool(vpn.get("auto_connect", True))
    mode = str(vpn.get("connect_mode") or "always").lower()
    if mode not in CONNECT_MODES:
        raise ValueError(f"Invalid connect mode: {mode}")
    vpn["connect_mode"] = mode
    vpn["presence_macs"] = _macs(vpn.get("presence_macs") or [])
    if mode == "presence" and not vpn["presence_macs"]:
        raise ValueError("Pick at least one device for 'only while these devices are home'")
    grace = int(vpn.get("presence_grace_min") or 5)
    if not 1 <= grace <= 120:
        raise ValueError("Grace period must be 1-120 minutes")
    vpn["presence_grace_min"] = grace
    vpn["yield_to_device_tunnel"] = bool(vpn.get("yield_to_device_tunnel", True))


def check_groups(group_ids: Iterable[str], groups: dict[str, dict],
                 routable_types: tuple[str, ...]) -> list[str]:
    """Group ids must exist and have internet access; deduplicated."""
    out: list[str] = []
    for gid in group_ids:
        g = groups.get(gid)
        if not g:
            raise ValueError(f"Group not found: {gid}")
        if g.get("type") not in routable_types:
            raise ValueError(f"Group '{g.get('name', gid)}' has no internet access")
        if gid not in out:
            out.append(gid)
    return out


def _domains(values) -> list[str]:
    out: list[str] = []
    for d in values:
        d = str(d).strip().strip(".").lower()
        if not d:
            continue
        if not _SAFE_DOMAIN_RE.match(d):
            raise ValueError(f"Invalid domain: {d}")
        if d not in out:
            out.append(d)
    return out


def _cidrs(values) -> list[str]:
    out: list[str] = []
    for c in values:
        if not str(c).strip():
            continue
        n = normalize_cidr(c)
        if not n:
            raise ValueError(f"Invalid IPv4 network (default routes not allowed): {c}")
        if n not in out:
            out.append(n)
    return out


def _macs(values) -> list[str]:
    out: list[str] = []
    for m in values:
        m = str(m).strip().lower().replace("-", ":")
        if not _MAC_RE.match(m):
            raise ValueError(f"Invalid MAC address: {m}")
        if m not in out:
            out.append(m)
    return out


def usable_pushed(routes: list) -> list[str]:
    out: list[str] = []
    for r in routes:
        n = normalize_cidr(r)
        if n and int(n.split("/")[1]) >= MIN_PUSHED_PREFIX and n not in out:
            out.append(n)
    return out


def is_connected(status: dict) -> bool:
    """The client's exact state wording isn't documented, so a tunnel IP
    with a non-down state also counts as connected."""
    state = str(status.get("state", "")).upper()
    if state in _CONNECTED_STATES:
        return True
    return bool(status.get("ip")) and state not in _DOWN_STATES


def routing_instance(v: dict, group_ipsets: dict[str, str], members: dict[str, str],
                     dnsmasq_ifaces: dict[str, str], gateway_ips: list[str]) -> dict:
    """What the router needs for one enabled split VPN."""
    cidrs = list(v.get("cidrs") or [])
    if v.get("use_pushed_routes", True):
        cidrs += usable_pushed(v.get("pushed_routes") or [])
    gids = v["group_ids"]
    return {
        "slot": v["slot"],
        "group_ipsets": [group_ipsets[g] for g in gids if g in group_ipsets],
        "src_macs": sorted({m for m, g in members.items() if g in gids}),
        "cidrs": cidrs,
        "dns_servers": list(v.get("pushed_dns") or []),
        "domains": list(v.get("domains") or []),
        "exclude_hosts": [v["server"]],
        "exclude_ips": gateway_ips,
        # "main" too: while a VPN group's tunnel is down its devices' DNS
        # falls back to the main dnsmasq (the tunnel's instance is gone), and
        # work names must still resolve.
        "dnsmasq_ifaces": sorted({dnsmasq_ifaces[g] for g in gids if g in dnsmasq_ifaces}
                                 | {"main"}),
    }
