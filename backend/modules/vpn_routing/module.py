"""VPN routing — public API and wiring.

Groups (profiles) and their egress: ProtonVPN tunnels (kernel WireGuard,
OpenVPN, proton-wg TCP/TLS), NoVPN / NoInternet groups, device → group
assignment, server selection (smart protocol, auto-optimizer), the profile
store and its router backup. See ``CLAUDE.md``.

Other code imports only from here.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from flask import Blueprint

import shared.persistence.profile_store as ps
import shared.persistence.secrets_manager as sm
from modules.vpn_routing.adapters.inbound import (
    http_assignments, http_profiles, http_proton_login, http_server_prefs, http_stream,
)
from modules.vpn_routing.adapters.inbound.auto_optimizer import start_optimizer, stop_optimizer
from modules.vpn_routing.adapters.inbound.device_tracker import start_tracker, stop_tracker
from modules.vpn_routing.adapters.outbound.proton_api import ProtonAPI
from modules.vpn_routing.adapters.outbound.router_api import RouterAPI
from modules.vpn_routing.application.backup_service import (
    backup_local_state_to_router, check_and_auto_restore,
)
from modules.vpn_routing.application.group_directory import (
    build_dnsmasq_iface_map, build_group_ipset_map,
)
from modules.vpn_routing.application.vpn_service import VPNService
from shared.events import EventBus, SettingsChanged
from shared.events import bus as default_bus
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")

__all__ = ["VpnRoutingModule", "build_router", "RouterAPI"]


def build_router(host: str, key_filename: str) -> RouterAPI:
    """The session's router hub (``RouterHub`` + VPN routing facades)."""
    return RouterAPI(host=host, key_filename=key_filename)


class VpnRoutingModule:
    name = "vpn_routing"

    def __init__(self, devices_service: Callable[[], Optional[object]] = lambda: None,
                 lan_service: Callable[[], Optional[object]] = lambda: None,
                 events: EventBus = default_bus, start_jobs: bool = True,
                 proton_factory: Callable[[], object] = ProtonAPI):
        self._devices_service = devices_service
        self._lan_service = lan_service
        self._start_jobs = start_jobs
        self._proton_factory = proton_factory
        self._proton = None
        self._service: Optional[VPNService] = None
        self._lock = threading.Lock()
        events.subscribe(SettingsChanged, self._on_settings_changed)

    # ── Public API ───────────────────────────────────────────────────────

    def service(self) -> Optional[VPNService]:
        """The unlocked session's VPNService (None while locked)."""
        return self._service

    def proton(self):
        """The process-wide ProtonVPN client (kept across lock/unlock)."""
        with self._lock:
            if self._proton is None:
                self._proton = self._proton_factory()
            return self._proton

    def device_assignments(self) -> dict:
        svc = self._service
        return svc.device_assignments() if svc is not None else {}

    def groups(self) -> list[dict]:
        """The canonical group list (router state merged with local metadata)."""
        svc = self._service
        return svc.build_profile_list() if svc is not None else []

    def groups_by_id(self) -> dict[str, dict]:
        """Local group records (type, name, options such as ``adblock``)."""
        return {p["id"]: p for p in ps.load().get("profiles", [])}

    def group_ipsets(self) -> dict[str, str]:
        """group id → MAC ipset its devices are in."""
        svc = self._service
        return build_group_ipset_map(svc.router) if svc is not None else {}

    def dnsmasq_ifaces(self) -> dict[str, str]:
        """group id → dnsmasq instance serving its devices."""
        svc = self._service
        return build_dnsmasq_iface_map(svc.router) if svc is not None else {}

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self) -> Blueprint:
        bp = Blueprint("vpn_routing", __name__)
        for child in (http_profiles.create_blueprint(self.service),
                      http_assignments.create_blueprint(self.service),
                      http_server_prefs.create_blueprint(self.service),
                      http_proton_login.create_blueprint(self.service),
                      http_stream.create_blueprint(self.service, self._devices_service)):
            bp.register_blueprint(child)
        return bp

    def on_unlock(self, ctx: UnlockContext) -> None:
        router, proton = ctx.router, self.proton()
        timed = _Timer()
        svc = VPNService(router, proton)
        self._service = svc
        timed("service_init")

        # Every profile_store save is pushed to the router (its backup).
        ps.register_save_callback(lambda path: backup_local_state_to_router(router, path))

        # Restore the local store from the router's backup BEFORE anything
        # reads it (device tracker, LAN/NoInternet sync).
        _try(lambda: check_and_auto_restore(router), "Auto-restore check")
        timed("auto_restore")

        config = sm.get_config()
        if config.get("alternative_routing") is False:
            proton.set_alternative_routing(False)

        if self._start_jobs:
            start_tracker(router, leases=self._dhcp_leases).poll_once()
        timed("tracker")

        if config.get("global_ipv6_enabled"):
            _try(router.firewall.ensure_ipv6_router_enabled, "IPv6 router enablement")
        _try(router.firewall.ensure_ipv6_leak_protection, "IPv6 leak protection setup")
        _try(router.firewall.ensure_chain_order, "Chain order setup")
        timed("ipv6")

        _try(svc.sync_noint_to_router, "NoInternet sync on unlock")
        timed("noint_sync")
        _try(svc.reconcile_proton_wg_ipsets, "proton-wg ipset reconciliation")
        timed("pwg_ipsets")

        if self._start_jobs:
            _try(lambda: start_optimizer(
                get_proton=lambda: svc.proton,
                get_router=lambda: svc.router,
                switch_fn=svc.switch_server,
                build_profile_list_fn=lambda r, d, proton=None: svc.build_profile_list(d),
            ), "Auto-optimizer start")
        timed("optimizer")

    def on_lock(self) -> None:
        self._service = None
        ps.register_save_callback(None)
        _try(stop_tracker, "Stop tracker on lock")
        _try(stop_optimizer, "Stop optimizer on lock")

    def _dhcp_leases(self) -> list:
        devices = self._devices_service()
        return devices.get_dhcp_leases() if devices is not None else []

    # ── Settings ─────────────────────────────────────────────────────────

    def _on_settings_changed(self, e: SettingsChanged) -> None:
        if "alternative_routing" in e.changes:
            _try(lambda: self.proton().set_alternative_routing(
                e.changes["alternative_routing"] is not False), "Alternative routing setting")
        if "global_ipv6_enabled" in e.changes and self._service is not None:
            _try(lambda: self._set_global_ipv6(bool(e.changes["global_ipv6_enabled"])),
                 "Global IPv6 setting")

    def _set_global_ipv6(self, enabled: bool) -> None:
        """Router-wide IPv6, cascaded to every LAN network (lan_access):
        enable router first, disable networks first."""
        firewall = self._service.router.firewall
        lan = self._lan_service()
        if enabled:
            firewall.ensure_ipv6_router_enabled()
            if lan is not None:
                lan.set_ipv6_all(True)
        else:
            if lan is not None:
                lan.set_ipv6_all(False)
            firewall.disable_ipv6_router()


def _try(fn, what: str) -> None:
    try:
        fn()
    except Exception as e:
        log.warning(f"{what} failed: {e}")


class _Timer:
    def __init__(self):
        self._t = time.time()

    def __call__(self, step: str) -> None:
        now = time.time()
        log.info(f"Unlock timing: {step}={now - self._t:.2f}s")
        self._t = now
