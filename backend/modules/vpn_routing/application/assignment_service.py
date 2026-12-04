"""Device Service — device → group assignment (VPN routing).

Listing, labels and reserved IPs live in ``modules/devices``; the devices
module invalidates its cache on ``AssignmentChanged``.
"""

import logging

import shared.persistence.profile_store as ps
from consts import (
    PROFILE_TYPE_VPN,
    PROTO_WIREGUARD,
)
from modules.vpn_routing.domain.profile_keys import (
    local_router_key,
    router_rule_key,
)

log = logging.getLogger("flintvpn")


class AssignmentService:
    """Device → group assignment."""

    def __init__(self, router, ipset_ops):
        self._router = router
        self._ipset = ipset_ops

    def resolve_assignments(self, store_data: dict) -> dict:
        """Return {mac: profile_id} merging router VPN assignments + local non-VPN.

        VPN assignments come from router.from_mac (canonical). Matching is by
        stable (vpn_protocol, peer_id|client_id) key -- survives section
        renames by the GL.iNet UI.
        Non-VPN/NoInternet assignments come from local profile_store.
        """
        # (protocol, id) -> local profile_id  AND  router_section_name -> local profile_id
        key_to_pid = {}
        rule_section_to_pid = {}
        for p in store_data.get("profiles", []):
            if p.get("type") == PROFILE_TYPE_VPN:
                k = local_router_key(p)
                if k[1]:
                    key_to_pid[k] = p["id"]
                rn = (p.get("router_info") or {}).get("rule_name")
                if rn:
                    rule_section_to_pid[rn] = p["id"]

        try:
            rules = self._router.policy.get_flint_vpn_rules()
        except Exception:
            rules = []
        # router section name -> local profile_id, resolved via stable key
        section_to_pid = {}
        for rule in rules:
            section = rule.get("rule_name", "")
            if not section:
                continue
            key = router_rule_key(rule)
            pid = key_to_pid.get(key) or rule_section_to_pid.get(section)
            if pid:
                section_to_pid[section] = pid

        try:
            vpn_assignments_raw = self._router.devices.get_device_assignments()
        except Exception:
            vpn_assignments_raw = {}

        out = {}
        for mac, section in vpn_assignments_raw.items():
            pid = section_to_pid.get(section)
            if pid:
                out[mac] = pid
            # Else: orphan rule on router -- device shows as unassigned

        # proton-wg profiles: merge ipset membership + local store.
        # Ipsets are ephemeral (lost on firewall reload / vpn-client restart),
        # so the local store is the durable backup.  If the ipset is missing
        # members that the local store has, re-add them (self-healing).
        for p in store_data.get("profiles", []):
            ri = p.get("router_info") or {}
            if not ri.get("vpn_protocol", "").startswith("wireguard-"):
                continue
            ipset_name = ri.get("ipset_name", f"pwg_mac_{ri.get('tunnel_id', 0)}")
            ipset_macs = set()
            try:
                for mac_val in self._ipset.list_members(ipset_name):
                    m = mac_val.lower()
                    ipset_macs.add(m)
                    out[m] = p["id"]
            except Exception:
                pass
            # Merge from local store (durable) and self-heal ipset
            for mac_val, pid in store_data.get("device_assignments", {}).items():
                if pid != p["id"]:
                    continue
                m = mac_val.lower()
                out[m] = p["id"]
                if m not in ipset_macs:
                    try:
                        self._ipset.ensure_and_add(ipset_name, m)
                    except Exception:
                        pass

        # Non-VPN: local store
        for mac, pid in store_data.get("device_assignments", {}).items():
            if pid is None:
                continue
            for p in store_data.get("profiles", []):
                if p.get("id") == pid and p.get("type") != PROFILE_TYPE_VPN:
                    out[mac] = pid
                    break
        return out

    def assign_device(self, mac, profile_id, sync_noint_fn=None, sync_adblock_fn=None):
        """Assign a device to a profile.

        VPN assignments are written ONLY to the router (source of truth).
        Non-VPN/NoInternet assignments are written to local profile_store.

        sync_noint_fn and sync_adblock_fn are callbacks from VPNService to
        trigger cross-system sync after assignment.

        Raises:
            ValueError: If the MAC address is invalid.
            NotFoundError: If the target profile is not found.
        """
        from modules.vpn_routing.application.vpn_service import NotFoundError

        mac = ps.validate_mac(mac)

        store_data = ps.load()

        # Always clear any router VPN rule containing this MAC (idempotent).
        # NoInternet membership is handled by the LAN sync at the end (single
        # ipset, derived from local assignments).
        try:
            self._router.devices.remove_device_from_all_vpn(mac)
        except Exception as e:
            log.warning(f"remove_device_from_all_vpn({mac}) failed: {e}")
        # Also remove from proton-wg persistent .macs files
        try:
            self._router.proton_wg.remove_mac_from_all_tunnels(mac)
        except Exception as e:
            log.warning(f"remove_mac_from_all_tunnels({mac}) failed: {e}")

        # Apply new assignment
        if profile_id:
            new_profile = ps.get_profile(profile_id)
            if not new_profile:
                raise NotFoundError("Profile not found")

            if new_profile["type"] == PROFILE_TYPE_VPN and new_profile.get("router_info"):
                ri = new_profile["router_info"]
                proto = ri.get("vpn_protocol", PROTO_WIREGUARD)
                # Router is the source for VPN assignments. Drop any local
                # entry so we don't double-track (and so a future unassign
                # can write a fresh sticky-None marker).
                if mac in store_data.get("device_assignments", {}):
                    del store_data["device_assignments"][mac]
                    ps.save(store_data)
                if proto.startswith("wireguard-"):
                    # proton-wg: triple-write for zero-gap reliability.
                    # 1. Router .macs file — persistent, survives any flush
                    # 2. ipset add — immediate kernel routing effect
                    # 3. Local store — backup for app-level resolution
                    iface = ri.get("tunnel_name", "")
                    ipset_name = ri.get("ipset_name", f"pwg_mac_{ri.get('tunnel_id', 0)}")
                    if iface:
                        self._router.proton_wg.add_tunnel_mac(iface, mac)
                    self._ipset.ensure_and_add(ipset_name, mac)
                    ps.assign_device(mac, profile_id)
                else:
                    # Kernel WG / OpenVPN: use route_policy rule
                    self._router.devices.set_device_vpn(mac, ri["rule_name"])
            else:
                # no_vpn / no_internet -- local store; LAN sync below applies the
                # router-side execution (NoInternet ipset membership).
                ps.assign_device(mac, profile_id)
        else:
            # Explicit unassign. Write a sticky-None marker so the device tracker
            # won't auto-reassign this MAC to the guest group on the next unlock
            # or restart (the in-memory _known_macs set is wiped on every fresh
            # tracker instance, so the local store is the only durable signal).
            ps.assign_device(mac, None)

        target = ps.get_profile(profile_id)["name"] if profile_id and ps.get_profile(profile_id) else "Unassigned"
        log.info(f"Device {mac} assigned to '{target}'")

        # Single sync handles both LAN access (per-group ipsets) and NoInternet
        # (the global fvpn_noint_ips ipset).
        if sync_noint_fn:
            try:
                sync_noint_fn()
            except Exception as e:
                log.warning(f"LAN sync after assignment failed: {e}")

        if sync_adblock_fn:
            sync_adblock_fn()

        # Re-sync /proc/dns_mark/rule<id>/macs for all active proton-wg
        # tunnels.
        #
        # The MAC mutations above (remove_mac_from_all_tunnels, add_tunnel_mac,
        # ipset add/remove) updated on-disk .macs files and runtime ipsets,
        # but NOT the kernel dns_mark proc state. dns_mark is GL.iNet's
        # pre-routing DNS-marking module — it stamps an fwmark on every DNS
        # packet *before* iptables, based on the source MAC matching one of
        # the rules in /proc/dns_mark/rule<id>/macs. Without this rebuild,
        # a device unassigned from a proton-wg group keeps having its DNS
        # queries marked through that tunnel even though it's no longer in
        # the ipset. Result: DNS resolves through a tunnel the device
        # shouldn't be using, and downstream apps see "can't resolve host".
        #
        # The rebuild is unconditional but cheap when no proton-wg tunnels
        # exist (early return, single SSH call). Device assignments are
        # user-initiated rare events — the SSH cost is well within the API's
        # response budget. Wrapped in try/except because a router-side
        # failure here must not surface as an assignment failure: the user-
        # visible state (ipset + .macs + local store) is already correct,
        # and the dns_mark drift will self-heal on the next firewall reload
        # (the include script re-runs mangle_rules.sh which now properly
        # clears stale entries).
        try:
            self._router.proton_wg.rebuild_mangle_rules()
        except Exception as e:
            log.warning(
                f"rebuild_mangle_rules after assign_device({mac}) "
                f"failed: {e}"
            )

        # Same drift for kernel-WG / OpenVPN groups: GL rebuilds their dns_mark
        # lists only on a vpn-client restart (see RouterDevices.sync_kernel_dns_marks).
        try:
            self._router.devices.sync_kernel_dns_marks()
        except Exception as e:
            log.warning(f"sync_kernel_dns_marks after assign_device({mac}) failed: {e}")

