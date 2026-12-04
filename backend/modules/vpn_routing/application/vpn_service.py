"""VPN Service — Top-level orchestrator facade.

Composes ProfileService, AssignmentService, IpsetOps, SmartProtocolManager,
and profile_list_builder into a unified interface. Owns tunnel control
(connect/disconnect), cross-cutting sync operations, and device delegation.

All callers (Flask routes, CLI, background threads) use VPNService as the
single entry point. No Flask dependency.
"""

import logging
import threading

import shared.persistence.profile_store as ps
from consts import (
    HEALTH_RED,
    PROTO_WIREGUARD,
)
from modules.vpn_routing.application.tunnel_strategy import get_strategy
from modules.vpn_routing.application.protocol_limits import MAX_WG_GROUPS, MAX_OVPN_GROUPS, MAX_PWG_GROUPS
from modules.vpn_routing.application.smart_protocol import SmartProtocolManager
from modules.vpn_routing.application.assignment_service import AssignmentService
from modules.vpn_routing.domain.profile_keys import local_router_key, router_rule_key
from modules.vpn_routing.application.profile_healer import ProfileHealer
from modules.vpn_routing.application.profile_service import (
    ProfileService, require_vpn_profile,
    NotFoundError, ConflictError, LimitExceededError, NotLoggedInError,
)
import modules.vpn_routing.application.profile_list_builder as profile_list_builder

log = logging.getLogger("flintvpn")

# ── Re-exports (backward compatibility) ─────────────────────────────────────

from modules.vpn_routing.application.backup_service import (  # noqa: E402, F401
    backup_local_state_to_router,
    check_and_auto_restore,
    ROUTER_BACKUP_PATH,
)

# Backward-compatible aliases for imports from other modules / tests.
_local_router_key = local_router_key
_router_rule_key = router_rule_key


# ── VPNService class ────────────────────────────────────────────────────────


class VPNService:
    """Top-level orchestrator. Composes focused services.

    All methods raise exceptions on error (NotFoundError, ConflictError,
    LimitExceededError, NotLoggedInError, ValueError, RuntimeError) instead
    of returning HTTP responses.
    """

    # Kept as class attrs for backward compatibility (tests reference VPNService.MAX_WG_GROUPS).
    MAX_WG_GROUPS = MAX_WG_GROUPS
    MAX_OVPN_GROUPS = MAX_OVPN_GROUPS
    MAX_PWG_GROUPS = MAX_PWG_GROUPS

    def __init__(self, router, proton, strategies: dict = None):
        self.router = router
        self.proton = proton
        self.strategies = strategies or {}
        self._ipset = router.ipset_ops
        self._devices = AssignmentService(router, self._ipset)
        self._healer = ProfileHealer(self._ipset)
        self._switch_locks = {}
        self._smart = SmartProtocolManager(
            change_protocol_fn=self.change_protocol,
            get_switch_lock_fn=lambda pid: self._switch_locks.setdefault(pid, threading.RLock()),
        )
        self._profiles = ProfileService(
            router, proton, self._ipset, self._switch_locks,
            cancel_smart_fn=self._smart_cancel,
            sync_noint_fn=self.sync_noint_to_router,
            sync_adblock_fn=self.sync_adblock_to_router,
            reconcile_ipset_fn=self._reconcile_proton_wg_ipset_members,
        )

    # ── Profile List (delegates to profile_list_builder) ────────────────────

    def build_profile_list(self, store_data: dict = None) -> list:
        return profile_list_builder.build_profile_list(
            self.router, self.proton, self._healer, store_data,
        )

    # ── Profile CRUD + Mutations (delegates to ProfileService) ──────────────

    def create_profile(self, *args, **kwargs):
        return self._profiles.create_profile(*args, **kwargs)

    def update_profile(self, *args, **kwargs):
        return self._profiles.update_profile(*args, **kwargs)

    def delete_profile(self, *args, **kwargs):
        return self._profiles.delete_profile(*args, **kwargs)

    def change_type(self, *args, **kwargs):
        return self._profiles.change_type(*args, **kwargs)

    def switch_server(self, *args, **kwargs):
        return self._profiles.switch_server(*args, **kwargs)

    def change_protocol(self, *args, **kwargs):
        return self._profiles.change_protocol(*args, **kwargs)

    def reorder_profiles(self, *args, **kwargs):
        return self._profiles.reorder_profiles(*args, **kwargs)

    def set_guest_profile(self, *args, **kwargs):
        return self._profiles.set_guest_profile(*args, **kwargs)

    # ── Tunnel Control ──────────────────────────────────────────────────────

    def connect_profile(self, profile_id):
        """Bring a VPN profile's tunnel up. Returns immediately.

        If the profile has ``smart_protocol`` enabled in its options, registers
        it for background monitoring. The SSE tick calls
        ``tick_smart_protocol()`` every 10s to check health and switch
        protocols if the tunnel doesn't establish.
        """
        profile = require_vpn_profile(profile_id)

        ri = profile.get("router_info", {})
        if not ri.get("rule_name"):
            raise ValueError("No tunnel configured. Try changing the server to recreate it.")

        proto = ri.get("vpn_protocol", PROTO_WIREGUARD)

        try:
            log.info(f"Connecting profile '{profile['name']}' (rule={ri['rule_name']}, protocol={proto})")
            strategy = get_strategy(proto)
            health = strategy.connect(self.router, ri)
            log.info(f"Profile '{profile['name']}' connect issued (health={health})")

            # vpn-client restart (kernel WG / OVPN) flushes src_mac_* ipsets.
            # proton-wg now uses pwg_mac_* prefix (immune), but run the
            # mangle script for robustness in case of any ipset drift.
            if not proto.startswith("wireguard-"):
                self._reconcile_proton_wg_ipset_members()

            # Register for smart protocol monitoring if enabled
            opts = profile.get("options") or {}
            if opts.get("smart_protocol") and not self._smart.is_pending(profile_id):
                self._smart.register(profile_id, proto)

            return {"success": True, "health": health}
        except Exception as e:
            log.error(f"Failed to connect profile '{profile['name']}': {e}", exc_info=True)
            raise

    def disconnect_profile(self, profile_id):
        """Bring a VPN profile's tunnel down.

        Also cancels any pending smart protocol retry for this profile.
        """
        self._smart_cancel(profile_id)

        profile = require_vpn_profile(profile_id)

        ri = profile.get("router_info", {})
        if not ri.get("rule_name"):
            raise ValueError("No tunnel configured")

        proto = ri.get("vpn_protocol", PROTO_WIREGUARD)

        try:
            log.info(f"Disconnecting profile '{profile['name']}' (rule={ri['rule_name']})")
            strategy = get_strategy(proto)
            strategy.disconnect(self.router, ri)
            log.info(f"Profile '{profile['name']}' disconnected")

            # vpn-client restart (kernel WG / OVPN) flushes src_mac_* ipsets.
            # proton-wg uses pwg_mac_* (immune), but reconcile for robustness.
            if not proto.startswith("wireguard-"):
                self._reconcile_proton_wg_ipset_members()

            return {"success": True, "health": HEALTH_RED}
        except Exception as e:
            log.error(f"Failed to disconnect profile '{profile['name']}': {e}", exc_info=True)
            raise

    # ── Smart Protocol ──────────────────────────────────────────────────────

    def _smart_cancel(self, profile_id):
        """Cancel smart protocol monitoring for a profile."""
        self._smart.cancel(profile_id)

    def tick_smart_protocol(self):
        """Called every SSE tick (~10s). Delegates to SmartProtocolManager."""
        self._smart.tick(self.router)

    def get_smart_protocol_status(self):
        """Return smart protocol retry status for SSE streaming."""
        return self._smart.get_status()

    # ── DNS Ad Block Sync ───────────────────────────────────────────────────

    def sync_adblock_to_router(self):
        """Groups' DNS targets may have changed: the dns_filtering module
        (subscribed to ``GroupChanged``) re-targets the blocklist."""
        from shared.events import GroupChanged, bus
        bus.publish(GroupChanged())

    # ── Device operations (delegate to AssignmentService) ───────────────────────

    def _resolve_device_assignments(self, store_data: dict) -> dict:
        return self._devices.resolve_assignments(store_data)

    def device_assignments(self) -> dict:
        """{mac: group_id} for every assigned device (router + local store)."""
        return self._devices.resolve_assignments(ps.load())

    def assign_device(self, mac, profile_id):
        self._devices.assign_device(
            mac, profile_id,
            sync_noint_fn=self.sync_noint_to_router,
            sync_adblock_fn=self.sync_adblock_to_router,
        )

    # ── proton-wg ipset reconciliation ──────────────────────────────────────

    def _reconcile_proton_wg_ipset_members(self):
        """Re-add proton-wg device MACs to their ipsets from local store."""
        self._ipset.reconcile_proton_wg_members()

    def reconcile_proton_wg_ipsets(self):
        """Ensure proton-wg ipsets exist, populate, and rebuild mangle rules."""
        self._ipset.reconcile_proton_wg_full()

    # ── NoInternet Sync ─────────────────────────────────────────────────────

    def sync_noint_to_router(self):
        """Reconcile the NoInternet ipset on the router with local intent."""
        try:
            result = self.router.noint.sync(store=ps.load())
            if result.get("applied"):
                log.info(
                    f"NoInternet sync applied: adds={result.get('adds', 0)}, "
                    f"removes={result.get('removes', 0)}, "
                    f"reload={result.get('reload', False)}"
                )
        except Exception as e:
            log.warning(f"NoInternet sync failed: {e}")
