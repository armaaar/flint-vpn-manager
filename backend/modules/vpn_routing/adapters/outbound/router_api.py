"""``RouterAPI`` — the router hub plus VPN routing's facades.

``shared.router.hub.RouterHub`` provides the SSH transport and the generic
tools (uci, ipset_tool, iptables, ip6tables, iproute, service_ctl); this
subclass adds VPN routing's facades (policy, tunnel, firewall, devices,
wireguard, openvpn, proton_wg) and two accessors other modules' adapters
(``lan_access``) for legacy readers.
"""

from shared.router.hub import RouterHub


class RouterAPI(RouterHub):
    """The unlocked session's router: hub tools + VPN routing facades."""

    # ── Feature Layer Properties ─────────────────────────────────────────

    @property
    def policy(self):
        if not hasattr(self, "_policy_facade"):
            from modules.vpn_routing.adapters.outbound.router_policy import RouterPolicy
            self._policy_facade = RouterPolicy(self.uci, self)
        return self._policy_facade

    @property
    def tunnel(self):
        if not hasattr(self, "_tunnel_facade"):
            from modules.vpn_routing.adapters.outbound.router_tunnel import RouterTunnel
            self._tunnel_facade = RouterTunnel(
                self.uci, self.service_ctl, self,
                ipv6_mangle_rebuild=lambda: self.proton_wg._rebuild_ipv6_mangle_rules(),
            )
        return self._tunnel_facade

    @property
    def firewall(self):
        if not hasattr(self, "_firewall_facade"):
            from modules.vpn_routing.adapters.outbound.router_firewall import RouterFirewall
            self._firewall_facade = RouterFirewall(
                self.uci, self.ipset_tool, self.service_ctl, self,
            )
        return self._firewall_facade

    @property
    def devices(self):
        if not hasattr(self, "_devices_facade"):
            from modules.vpn_routing.adapters.outbound.router_assignments import RouterDevices
            self._devices_facade = RouterDevices(
                self.uci, self.ipset_tool, self.iproute, self.service_ctl,
                self.policy, self,
            )
        return self._devices_facade

    @property
    def lan_access(self):
        if not hasattr(self, "_lan_access_facade"):
            from modules.lan_access.module import build_router_adapter
            self._lan_access_facade = build_router_adapter(self)
        return self._lan_access_facade

    @property
    def ipset_ops(self):
        from modules.vpn_routing.adapters.outbound.ipset_ops import IpsetOps
        return self._lazy("_ipset_ops", lambda: IpsetOps(self))

    @property
    def noint(self):
        from modules.vpn_routing.adapters.outbound.noint_sync import NointSync
        return self._lazy("_noint", lambda: NointSync(self))

    @property
    def wireguard(self):
        if not hasattr(self, "_wireguard_facade"):
            from modules.vpn_routing.adapters.outbound.router_wireguard import RouterWireguard
            from shared.router.coordination.tunnel_ids import next_tunnel_id
            self._wireguard_facade = RouterWireguard(
                self.uci, self.service_ctl, next_tunnel_id, self,
            )
        return self._wireguard_facade

    @property
    def openvpn(self):
        if not hasattr(self, "_openvpn_facade"):
            from modules.vpn_routing.adapters.outbound.router_openvpn import RouterOpenvpn
            from shared.router.coordination.tunnel_ids import next_tunnel_id
            self._openvpn_facade = RouterOpenvpn(
                self.uci, self.service_ctl, next_tunnel_id, self,
            )
        return self._openvpn_facade

    @property
    def proton_wg(self):
        if not hasattr(self, "_proton_wg_facade"):
            from modules.vpn_routing.adapters.outbound.router_proton_wg import RouterProtonWG
            from shared.router.coordination.tunnel_ids import next_tunnel_id
            self._proton_wg_facade = RouterProtonWG(
                self.uci, self.ipset_tool, self.iptables, self.iproute,
                self.service_ctl, next_tunnel_id, self,
            )
        return self._proton_wg_facade

    # ── ID helpers (used by tests) ───────────────────────────────────────

    def _next_peer_id(self) -> int:
        return self.wireguard._next_peer_id()

    def _next_ovpn_client_id(self) -> int:
        return self.openvpn._next_ovpn_client_id()
