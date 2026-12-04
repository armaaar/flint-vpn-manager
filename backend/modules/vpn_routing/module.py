"""VPN routing — public API.

Groups (profiles) and their egress: ProtonVPN tunnels (kernel WireGuard,
OpenVPN, proton-wg TCP/TLS), NoVPN / NoInternet groups, device → group
assignment, server selection (smart protocol, auto-optimizer), the profile
store and its router backup. See ``CLAUDE.md``.

Other code imports only from here.
"""

from __future__ import annotations

from modules.vpn_routing.adapters.inbound.auto_optimizer import start_optimizer, stop_optimizer
from modules.vpn_routing.adapters.inbound.device_tracker import (
    get_tracker, start_tracker, stop_tracker,
)
from modules.vpn_routing.adapters.outbound.proton_api import ProtonAPI
from modules.vpn_routing.adapters.outbound.router_api import RouterAPI
from modules.vpn_routing.application.backup_service import (
    backup_local_state_to_router, check_and_auto_restore,
)
from modules.vpn_routing.application.group_directory import (
    build_dnsmasq_iface_map, build_group_ipset_map, resolve_group_members,
)
from modules.vpn_routing.application.vpn_service import (
    ConflictError, LimitExceededError, NotFoundError, NotLoggedInError, VPNService,
)

__all__ = [
    "ConflictError", "LimitExceededError", "NotFoundError", "NotLoggedInError",
    "ProtonAPI", "RouterAPI", "VPNService",
    "blueprints",
    "backup_local_state_to_router", "check_and_auto_restore",
    "build_dnsmasq_iface_map", "build_group_ipset_map", "resolve_group_members",
    "get_tracker", "start_tracker", "stop_tracker", "start_optimizer", "stop_optimizer",
]


def blueprints() -> list:
    """Flask blueprints (imported lazily: the routes still reach the legacy
    ``service_registry``, which imports this module)."""
    from modules.vpn_routing.adapters.inbound.http_assignments import devices_bp
    from modules.vpn_routing.adapters.inbound.http_profiles import profiles_bp
    return [profiles_bp, devices_bp]
