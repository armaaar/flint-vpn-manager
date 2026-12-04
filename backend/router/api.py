"""Router API for GL.iNet Flint 2 (GL-MT6000) management via SSH.

Two-layer architecture:
  - **Tool layer** (router_tools/): Uci, Ipset, Iptables, Iproute, ServiceCtl
  - **Feature layer**: RouterPolicy, RouterTunnel, RouterFirewall, RouterDevices,
    RouterWireguard, RouterOpenvpn, RouterProtonWG, RouterAdblock, RouterLanAccess

The SSH transport is inherited from ``shared.router.ssh.RouterSsh``; this
class lazy-loads both layers and exposes backward-compatible delegate methods.
"""

from typing import Optional

from shared.router.ssh import RouterSsh

# WireGuard mark base for route policy (matches rtp2.sh)
WG_MARK_BASE = 0x1000

# Max simultaneous WireGuard client interfaces (firmware limit)
MAX_WG_INTERFACES = 5

# Proton-WG constants (re-exported for backward compat)
PROTON_WG_DIR = "/etc/fvpn/protonwg"


class RouterAPI(RouterSsh):
    """SSH-based API for managing the GL.iNet Flint 2 router.

    The transport (connect/exec/exec_bytes/read_file/write_file/write_bytes,
    CommandGuard) lives in ``shared.router.ssh.RouterSsh``; this hub adds the
    lazily-built tool and facade layers. Facades move into their modules
    during the modular-monolith migration (see backend/modules/CLAUDE.md).
    """

    # Re-export for backward compatibility (ipset_ops, profile_healer, etc.)
    PROTON_WG_DIR = PROTON_WG_DIR

    def get_router_fingerprint(self) -> str:
        """Stable identifier for the physical router (br-lan MAC)."""
        try:
            return self.exec(
                "cat /sys/class/net/br-lan/address 2>/dev/null || true"
            ).strip()
        except Exception:
            return ""

    # ── Backward-compat helpers (delegate to tool layer) ─────────────────

    def _uci_batch(self, section, fields, commit, add_lists=None):
        """Delegates to ``self.uci.batch_set()``."""
        self.uci.batch_set(section, fields, commit, add_lists)

    @staticmethod
    def _parse_uci_show(raw, prefix):
        """Delegates to ``Uci.parse_show()``."""
        from router.tools.uci import Uci
        return Uci.parse_show(raw, prefix)

    # ── Tool Layer Properties ────────────────────────────────────────────

    @property
    def uci(self):
        if not hasattr(self, "_uci_tool"):
            from router.tools.uci import Uci
            self._uci_tool = Uci(self)
        return self._uci_tool

    @property
    def ipset_tool(self):
        if not hasattr(self, "_ipset_tool"):
            from router.tools.ipset import Ipset
            self._ipset_tool = Ipset(self)
        return self._ipset_tool

    @property
    def iptables(self):
        if not hasattr(self, "_iptables_tool"):
            from router.tools.iptables import Iptables
            self._iptables_tool = Iptables(self)
        return self._iptables_tool

    @property
    def iproute(self):
        if not hasattr(self, "_iproute_tool"):
            from router.tools.iproute import Iproute
            self._iproute_tool = Iproute(self)
        return self._iproute_tool

    @property
    def service_ctl(self):
        if not hasattr(self, "_service_ctl_tool"):
            from router.tools.service_ctl import ServiceCtl
            self._service_ctl_tool = ServiceCtl(self)
        return self._service_ctl_tool

    @property
    def ip6tables(self):
        if not hasattr(self, "_ip6tables_tool"):
            from router.tools.iptables import Ip6tables
            self._ip6tables_tool = Ip6tables(self)
        return self._ip6tables_tool

    # ── Feature Layer Properties ─────────────────────────────────────────

    @property
    def policy(self):
        if not hasattr(self, "_policy_facade"):
            from router.facades.policy import RouterPolicy
            self._policy_facade = RouterPolicy(self.uci, self)
        return self._policy_facade

    @property
    def tunnel(self):
        if not hasattr(self, "_tunnel_facade"):
            from router.facades.tunnel import RouterTunnel
            self._tunnel_facade = RouterTunnel(
                self.uci, self.service_ctl, self,
                ipv6_mangle_rebuild=lambda: self.proton_wg._rebuild_ipv6_mangle_rules(),
            )
        return self._tunnel_facade

    @property
    def firewall(self):
        if not hasattr(self, "_firewall_facade"):
            from router.facades.firewall import RouterFirewall
            self._firewall_facade = RouterFirewall(
                self.uci, self.ipset_tool, self.service_ctl, self,
            )
        return self._firewall_facade

    @property
    def devices(self):
        if not hasattr(self, "_devices_facade"):
            from router.facades.devices import RouterDevices
            self._devices_facade = RouterDevices(
                self.uci, self.ipset_tool, self.iproute, self.service_ctl,
                self.policy, self,
            )
        return self._devices_facade

    @property
    def adblock(self):
        if not hasattr(self, "_adblock_facade"):
            from router.facades.adblock import RouterAdblock
            self._adblock_facade = RouterAdblock(
                self.uci, self.ipset_tool, self.iptables, self.service_ctl, self,
                ip6tables=self.ip6tables,
            )
        return self._adblock_facade

    @property
    def lan_access(self):
        if not hasattr(self, "_lan_access_facade"):
            from router.facades.lan_access import RouterLanAccess
            self._lan_access_facade = RouterLanAccess(
                self.uci, self.iptables, self.service_ctl, self,
                ip6tables=self.ip6tables,
            )
        return self._lan_access_facade

    @property
    def wireguard(self):
        if not hasattr(self, "_wireguard_facade"):
            from router.facades.wireguard import RouterWireguard
            from router.tunnel_id_alloc import next_tunnel_id
            self._wireguard_facade = RouterWireguard(
                self.uci, self.service_ctl, next_tunnel_id, self,
            )
        return self._wireguard_facade

    @property
    def openvpn(self):
        if not hasattr(self, "_openvpn_facade"):
            from router.facades.openvpn import RouterOpenvpn
            from router.tunnel_id_alloc import next_tunnel_id
            self._openvpn_facade = RouterOpenvpn(
                self.uci, self.service_ctl, next_tunnel_id, self,
            )
        return self._openvpn_facade

    @property
    def vpn_bypass(self):
        if not hasattr(self, "_vpn_bypass_facade"):
            from router.facades.vpn_bypass import RouterVpnBypass
            self._vpn_bypass_facade = RouterVpnBypass(
                self.uci, self.ipset_tool, self.iptables, self.iproute,
                self.service_ctl, self,
                ip6tables=self.ip6tables,
            )
        return self._vpn_bypass_facade

    @property
    def split_vpn(self):
        if not hasattr(self, "_split_vpn_facade"):
            from router.facades.split_vpn import RouterSplitVpn
            self._split_vpn_facade = RouterSplitVpn(self.uci, self)
        return self._split_vpn_facade

    @property
    def proton_wg(self):
        if not hasattr(self, "_proton_wg_facade"):
            from router.facades.proton_wg import RouterProtonWG
            from router.tunnel_id_alloc import next_tunnel_id
            self._proton_wg_facade = RouterProtonWG(
                self.uci, self.ipset_tool, self.iptables, self.iproute,
                self.service_ctl, next_tunnel_id, self,
            )
        return self._proton_wg_facade

    # ── Shared helpers ───────────────────────────────────────────────────

    # ── Backward-compat ID helpers (used by tests) ────────────────────────

    def _next_tunnel_id(self) -> int:
        from router.tunnel_id_alloc import next_tunnel_id
        return next_tunnel_id(self)

    def _next_peer_id(self) -> int:
        return self.wireguard._next_peer_id()

    def _next_ovpn_client_id(self) -> int:
        return self.openvpn._next_ovpn_client_id()
