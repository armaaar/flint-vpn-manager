"""Profile Keys — Shared key-matching helpers for profile ↔ router rule correlation.

Used by both vpn_service.py (build_profile_list) and device_service.py
(_resolve_device_assignments) to match local profiles to router rules
via a stable (vpn_protocol, peer_id|client_id) key.
"""

from consts import PROTO_OPENVPN, PROTO_WIREGUARD


def local_router_key(local_profile: dict) -> tuple:
    """Stable key for matching a local profile to a router rule.

    Uses (vpn_protocol, peer_id) for WG and (vpn_protocol, client_id) for OVPN.
    For proton-wg (wireguard-tcp/tls), uses (protocol, tunnel_name) since they
    don't have peer_id (managed outside vpn-client).
    """
    ri = local_profile.get("router_info") or {}
    vpn_protocol = ri.get("vpn_protocol", PROTO_WIREGUARD)
    if vpn_protocol.startswith("wireguard-"):
        # proton-wg: keyed by tunnel_name (protonwg0, protonwg1, etc.)
        return (vpn_protocol, ri.get("tunnel_name", ""))
    if vpn_protocol == PROTO_OPENVPN:
        cid = str(ri.get("client_id", "")).lstrip("peer_").lstrip("client_")
        return (PROTO_OPENVPN, cid)
    pid = str(ri.get("peer_id", "")).lstrip("peer_").lstrip("client_")
    return (PROTO_WIREGUARD, pid)


def router_rule_key(rule: dict) -> tuple:
    """Stable key for a router rule (matches local_router_key)."""
    via = rule.get("via_type", PROTO_WIREGUARD)
    if via == PROTO_OPENVPN:
        return (PROTO_OPENVPN, str(rule.get("client_id", "")))
    return (PROTO_WIREGUARD, str(rule.get("peer_id", "")))
