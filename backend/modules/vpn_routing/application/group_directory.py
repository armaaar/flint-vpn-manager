"""Group routing lookups behind ``VpnRoutingModule``'s public API
(``group_ipsets()``, ``dnsmasq_ifaces()``, ``groups()``), which VPN bypass,
split VPN and DNS filtering reach through their ``peers`` adapters:

- ``build_group_ipset_map``: group → MAC ipset
- ``build_dnsmasq_iface_map``: group → dnsmasq instance serving its devices
- ``resolve_group_members``: device MAC → group
"""

from __future__ import annotations


def build_group_ipset_map(router) -> dict[str, str]:
    """Map profile_id → MAC ipset name for group-scoped exceptions.

    Proton-wg tunnels have tunnel_id in local store. Kernel WG/OVPN
    tunnels need a UCI query — batched into a single SSH call.
    """
    import shared.persistence.profile_store as ps

    result: dict[str, str] = {}
    store = ps.load()
    profiles = store.get("profiles", [])

    # Proton-wg: tunnel_id is in local store (no SSH needed)
    uci_lookups: list[tuple[str, str]] = []  # (profile_id, rule_name)
    for p in profiles:
        if p.get("type") != "vpn":
            continue
        pid = p.get("id", "")
        ri = p.get("router_info", {})
        vpn_proto = ri.get("vpn_protocol", "")
        rule_name = ri.get("rule_name", "")

        if vpn_proto in ("wireguard-tcp", "wireguard-tls"):
            tunnel_id = ri.get("tunnel_id")
            if tunnel_id:
                result[pid] = f"pwg_mac_{tunnel_id}"
        elif rule_name:
            uci_lookups.append((pid, rule_name))

    # Kernel WG/OVPN: batch-query all tunnel_ids in one SSH call
    if uci_lookups:
        batch_cmd = "; ".join(
            f"echo $( uci -q get route_policy.{rn}.tunnel_id 2>/dev/null )"
            for _, rn in uci_lookups
        )
        try:
            raw = router.exec(batch_cmd).strip()
            for (pid, _), tid in zip(uci_lookups, raw.splitlines()):
                tid = tid.strip()
                if tid:
                    result[pid] = f"src_mac_{tid}"
        except Exception:
            pass

    return result


def build_dnsmasq_iface_map(router) -> dict[str, str]:
    """profile_id → dnsmasq instance serving that group's devices: ``main``
    for no-VPN groups, the tunnel interface for VPN groups (proton-wg run
    their own standalone instance; kernel WG/OVPN the one GL starts for the
    route_policy ``via`` interface). One SSH call."""
    import shared.persistence.profile_store as ps

    profiles = ps.load().get("profiles", [])
    try:
        rp_rules = router.uci.show("route_policy")
    except Exception:
        rp_rules = {}
    result: dict[str, str] = {}
    for p in profiles:
        ptype = p.get("type")
        if ptype == "no_vpn":
            result[p["id"]] = "main"
        elif ptype == "vpn":
            ri = p.get("router_info") or {}
            if ri.get("vpn_protocol") in ("wireguard-tcp", "wireguard-tls"):
                if ri.get("tunnel_name"):
                    result[p["id"]] = ri["tunnel_name"]
            else:
                via = rp_rules.get(ri.get("rule_name", ""), {}).get("via", "")
                if via and via != "novpn":
                    result[p["id"]] = via
    return result


def resolve_group_members(router) -> dict[str, str]:
    """mac → profile_id for every assigned device (kernel WG/OVPN members
    from route_policy ``from_mac``, which survives a disconnect)."""
    import shared.persistence.profile_store as ps
    from modules.vpn_routing.application.assignment_service import AssignmentService
    return AssignmentService(router, router.ipset_ops).resolve_assignments(ps.load())
