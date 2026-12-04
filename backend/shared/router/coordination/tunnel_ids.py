"""Shared tunnel ID allocator — scans route_policy, ipsets, and proton-wg
env files to find the next unused tunnel ID across all protocol types.

Allocation is serialised by a lock, and a returned ID is *reserved* for a
few minutes, so two concurrent creates can't both get the same ID before
either has written it to the router.
"""

import threading
import time

PROTON_WG_DIR = "/etc/fvpn/protonwg"

# An ID handed out is excluded from later allocations for this long; by
# then the caller has written it to route_policy / ipset / .env.
RESERVATION_SECONDS = 300

_lock = threading.Lock()
_reserved: dict[int, float] = {}


def _clear_reservations() -> None:
    """Test helper."""
    with _lock:
        _reserved.clear()


def next_tunnel_id(ssh) -> int:
    with _lock:
        now = time.monotonic()
        for tid, at in list(_reserved.items()):
            if now - at > RESERVATION_SECONDS:
                del _reserved[tid]
        tid = _scan_next_tunnel_id(ssh, exclude=set(_reserved))
        _reserved[tid] = now
        return tid


def _scan_next_tunnel_id(ssh, exclude: set[int]) -> int:
    """Find the next available tunnel ID (300-399).

    Scans three sources to avoid collisions:
    - route_policy tunnel_id fields (kernel WG + OpenVPN)
    - ipset names ``pwg_mac_<id>`` (proton-wg runtime)
    - proton-wg .env files ``FVPN_TUNNEL_ID=<id>`` (proton-wg persistent)

    Args:
        ssh: Object with ``exec()`` method (RouterAPI or SshExecutor).
    """
    # IDs used by route_policy (kernel WG + OVPN)
    existing = ssh.exec(
        "uci show route_policy 2>/dev/null | grep 'tunnel_id=' | "
        "sed \"s/.*='\\([^']*\\)'/\\1/\""
    )
    used = set(exclude)
    for line in existing.strip().splitlines():
        try:
            used.add(int(line.strip()))
        except ValueError:
            pass
    # IDs used by proton-wg (ipset names are pwg_mac_<tunnel_id>)
    # Also check legacy src_mac_ prefix for backwards compatibility
    ipsets = ssh.exec(
        "ipset list -n 2>/dev/null | grep -E '^(pwg_mac_|src_mac_)'"
    )
    for line in ipsets.strip().splitlines():
        line = line.strip()
        if line.startswith(("pwg_mac_", "src_mac_")):
            try:
                used.add(int(line.split("_")[-1]))
            except ValueError:
                pass
    # IDs claimed by proton-wg .env files (persist across reboots)
    env_ids = ssh.exec(
        f"grep -h '^FVPN_TUNNEL_ID=' {PROTON_WG_DIR}/*.env 2>/dev/null || true"
    )
    for line in env_ids.strip().splitlines():
        try:
            used.add(int(line.split("=", 1)[1].strip()))
        except (ValueError, IndexError):
            pass
    # Start from 300 to avoid conflicts with built-in IDs
    for tid in range(300, 400):
        if tid not in used:
            return tid
    raise RuntimeError("No available tunnel IDs")
