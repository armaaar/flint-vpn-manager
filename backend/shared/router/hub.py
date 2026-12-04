"""``RouterHub`` — the SSH transport plus lazily-built generic CLI tools.

What every module receives as ``UnlockContext.router``. Feature adapters
live in their modules and are built from these tools; VPN routing extends
the hub with its own facades (``modules.vpn_routing``).
"""

from __future__ import annotations

from shared.router.ssh import RouterSsh


class RouterHub(RouterSsh):

    def get_router_fingerprint(self) -> str:
        """Stable identifier for the physical router (br-lan MAC)."""
        try:
            return self.exec("cat /sys/class/net/br-lan/address 2>/dev/null || true").strip()
        except Exception:
            return ""

    def _lazy(self, attr: str, build):
        value = self.__dict__.get(attr)
        if value is None:
            value = build()
            self.__dict__[attr] = value
        return value

    @property
    def uci(self):
        from shared.router.tools.uci import Uci
        return self._lazy("_uci_tool", lambda: Uci(self))

    @property
    def ipset_tool(self):
        from shared.router.tools.ipset import Ipset
        return self._lazy("_ipset_tool", lambda: Ipset(self))

    @property
    def iptables(self):
        from shared.router.tools.iptables import Iptables
        return self._lazy("_iptables_tool", lambda: Iptables(self))

    @property
    def ip6tables(self):
        from shared.router.tools.iptables import Ip6tables
        return self._lazy("_ip6tables_tool", lambda: Ip6tables(self))

    @property
    def iproute(self):
        from shared.router.tools.iproute import Iproute
        return self._lazy("_iproute_tool", lambda: Iproute(self))

    @property
    def service_ctl(self):
        from shared.router.tools.service_ctl import ServiceCtl
        return self._lazy("_service_ctl_tool", lambda: ServiceCtl(self))
