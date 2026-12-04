"""LAN access use cases — networks, cross-network rules, device exceptions.

The router is the source of truth for networks and zone forwardings; the
``lan_access`` config section holds device exceptions (applied as iptables
rules) and the last-saved rule intent.
"""

from __future__ import annotations

import copy
import logging
from typing import Callable, Optional

from modules.lan_access.application.ports import (
    DeviceSource, LanRouter, LanStore, MdnsReflector,
)
from modules.lan_access.domain import networks as nets

log = logging.getLogger("flintvpn")


class LanAccessService:
    def __init__(self, router: LanRouter, store: LanStore, devices: DeviceSource,
                 mdns: MdnsReflector, on_networks_changed: Callable[[], None] = lambda: None):
        self._router = router
        self._store = store
        self._devices = devices
        self._mdns = mdns
        self._networks_changed = on_networks_changed

    # ── Read ─────────────────────────────────────────────────────────────

    def get_networks(self) -> list[dict]:
        return self._router.get_networks()

    def get_lan_overview(self) -> dict:
        networks = self._router.get_networks()
        return {
            "networks": networks,
            "access_rules": nets.access_matrix(networks, self._router.get_zone_forwardings()),
            "exceptions": self.get_exceptions(),
        }

    def get_network_devices(self, zone_id: str) -> list:
        subnet = nets.subnet_of(nets.find(self._router.get_networks(), zone_id))
        if subnet is None:
            return []
        return nets.devices_in(subnet, self._devices.get_dhcp_leases(),
                               self._devices.get_client_details(),
                               self._devices.get_arp_entries())

    def get_exceptions(self) -> list:
        return self._store.read().get("exceptions", [])

    # ── Access rules ─────────────────────────────────────────────────────

    def update_access_rules(self, rules: list[dict]) -> dict:
        """Apply zone forwardings on the router (the truth) and save the intent."""
        for rule in rules:
            src, dest = rule.get("src_zone", ""), rule.get("dest_zone", "")
            if not src or not dest or src == dest:
                continue
            try:
                self._router.set_zone_forwarding(src, dest, rule.get("allowed", False))
            except Exception as e:
                log.warning(f"Failed to set forwarding {src}→{dest}: {e}")
        self._store.mutate(lambda la: la.__setitem__("rules", rules))
        return {"success": True, "rules": rules}

    # ── Networks ─────────────────────────────────────────────────────────

    def create_network(self, data: dict) -> dict:
        name, password, isolation = nets.validate_new_network(data)
        networks = self._router.get_networks()
        zone_id = nets.new_zone_id(name, (n["id"] for n in networks))
        subnet_ip = nets.pick_subnet(networks)
        self._router.create_network(zone_id, name, password, subnet_ip, isolation)
        full_id = f"{nets.ZONE_PREFIX}{zone_id}"
        self._sync_mdns()
        # The subnet list grew: the new bridge needs its priority-50 rule.
        self._reapply_lan_routing()
        self._sync_vpn_source_ifs(extra=[full_id])
        self._networks_changed()
        log.info(f"Created network '{name}' (zone={full_id}, subnet={subnet_ip}/24)")
        return {"success": True, "zone_id": full_id}

    def update_network(self, zone_id: str, data: dict) -> dict:
        target = nets.require(self._router.get_networks(), zone_id)
        if "enabled" in data:
            self._router.enable_network(nets.wifi_sections(target),
                                        nets.enable_target(zone_id), data["enabled"])
            # Active subnet list changed → refresh the LAN-destined ip rules.
            self._reapply_lan_routing()
            self._networks_changed()
        for ssid_update in data.get("ssids", []):
            section = ssid_update.get("section", "")
            settings = nets.wifi_settings(ssid_update)
            if section and settings:
                self._router.update_network_wireless(section, settings)
        log.info(f"Updated network '{zone_id}'")
        return {"success": True}

    def delete_network(self, zone_id: str) -> dict:
        # Read the subnet before deleting, to prune exceptions inside it.
        subnet = nets.subnet_of(nets.find(self._router.get_networks(), zone_id))
        self._router.delete_network(zone_id)
        self._store.mutate(lambda la: nets.drop_zone(la, zone_id, subnet))
        self._sync_mdns()
        self._reapply_lan_routing()
        self._sync_vpn_source_ifs(exclude=zone_id)
        self._networks_changed()
        log.info(f"Deleted network '{zone_id}'")
        return {"success": True}

    def set_isolation(self, zone_id: str, enabled: bool) -> dict:
        sections = nets.wifi_sections(nets.require(self._router.get_networks(), zone_id))
        if sections:
            self._router.set_wifi_isolation(sections, enabled)
        return {"success": True, "zone": zone_id, "isolation": enabled}

    def set_ipv6(self, zone_id: str, enabled: bool) -> dict:
        nets.require(self._router.get_networks(), zone_id)
        self._router.set_ipv6(zone_id, enabled)
        return {"success": True, "zone": zone_id, "ipv6_enabled": enabled}

    def set_ipv6_all(self, enabled: bool) -> None:
        """Global IPv6 switch: every network with a different setting.
        Best effort per network."""
        for net in self._router.get_networks():
            if bool(net.get("ipv6_enabled")) == enabled:
                continue
            try:
                self._router.set_ipv6(net["id"], enabled)
            except Exception as e:
                log.warning(f"IPv6 {'enable' if enabled else 'disable'} on {net.get('id')} failed: {e}")

    # ── Device exceptions ────────────────────────────────────────────────

    def add_exception(self, data: dict) -> dict:
        exc = nets.new_exception(data or {}, self._router.get_networks())
        la = self._store.mutate(lambda la: la.setdefault("exceptions", []).append(exc))
        self._apply_exceptions(la["exceptions"])
        return {"success": True, "exception": exc}

    def remove_exception(self, exc_id: str) -> dict:
        def drop(la):
            la["exceptions"] = [e for e in la.get("exceptions", []) if e.get("id") != exc_id]
        la = self._store.mutate(drop)
        self._apply_exceptions(la["exceptions"])
        return {"success": True}

    # ── Unlock ───────────────────────────────────────────────────────────

    def reapply_all(self) -> None:
        """Prune stale exceptions/rules, re-apply exceptions, mDNS reflection
        and GL's VPN source list. Called on unlock.

        Applies even with zero exceptions: ``apply_device_exceptions`` also
        installs the priority-50 LAN-destined ip-rule override that keeps the
        router's own DNS replies to unassigned/NoInternet devices off the WAN
        fwmark route (the ChromeCast incident, debugging-catalogue.md).
        """
        la = self._store.read()
        if la.get("exceptions") or la.get("rules"):
            try:
                networks = self._router.get_networks()
            except Exception:
                networks = []
            if nets.prune_stale(copy.deepcopy(la), networks):  # write only on change
                removed: list[str] = []
                la = self._store.mutate(lambda s: removed.extend(nets.prune_stale(s, networks)))
                for r in removed:
                    log.info(f"LAN access: pruned stale {r}")
        exceptions = la.get("exceptions", [])
        self._apply_exceptions(exceptions)
        log.info(f"LAN access: reapplied {len(exceptions)} exception(s)")
        self._sync_mdns()
        self._sync_vpn_source_ifs()

    # ── Internal ─────────────────────────────────────────────────────────

    def _apply_exceptions(self, exceptions: list) -> None:
        try:
            self._router.apply_device_exceptions(exceptions)
        except Exception as e:
            log.warning(f"Failed to apply LAN access exceptions: {e}")

    def _reapply_lan_routing(self) -> None:
        """Refresh the priority-50 LAN-destined ip rules + firewall include
        after the active subnet list changed (idempotent)."""
        self._apply_exceptions(self.get_exceptions())

    def _sync_vpn_source_ifs(self, extra: Optional[list[str]] = None,
                             exclude: Optional[str] = None) -> None:
        """Keep every app-created network in GL's VPN source list. Never fatal."""
        try:
            ids = nets.app_network_ids(self._router.get_networks(), extra or (), exclude)
            if self._router.sync_vpn_source_ifs(ids):
                log.info(f"VPN source networks updated: {ids}")
        except Exception as e:
            log.warning(f"VPN source network sync failed: {e}")

    def _sync_mdns(self) -> None:
        try:
            self._mdns.setup_mdns_for_networks(self._router.get_networks())
            log.info("mDNS reflection: synced")
        except Exception as e:
            log.warning(f"mDNS reflection sync failed: {e}")
