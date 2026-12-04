"""Router devices facade — device → group assignment (route_policy
``from_mac``, proton-wg ipsets, GL dns_mark lists).

Discovery, static leases and labels live in the devices module
(``modules/devices``); the few legacy readers of leases/ARP/gl-clients are
delegated to its router adapter.
"""

from shared.router.coordination.uci_lock import uci_atomic


class RouterDevices:
    """Device assignment on the GL.iNet Flint 2 (moves to vpn_routing)."""

    def __init__(self, uci, ipset, iproute, service_ctl, policy, ssh):
        self._uci = uci
        self._ipset = ipset
        self._iproute = iproute
        self._service_ctl = service_ctl
        self._policy = policy
        self._ssh = ssh

    # ── Discovery (delegated to the devices module) ──────────────────────

    def _inventory(self):
        from modules.devices.module import build_inventory
        return build_inventory(self._uci, self._iproute, self._service_ctl, self._ssh)

    def get_dhcp_leases(self) -> list[dict]:
        return self._inventory().get_dhcp_leases()

    def get_arp_entries(self) -> list[dict]:
        return self._inventory().get_arp_entries()

    def get_client_details(self) -> dict:
        return self._inventory().get_client_details()

    # ── Device Assignments ───────────────────────────────────────────────

    def get_device_assignments(self) -> dict:
        """Return {mac: rule_name} for every device in any Flint VPN Manager rule's from_mac.

        VPN device assignments are router-canonical. This is the live
        source of truth.
        """
        rules = self._policy.get_flint_vpn_rules()
        out = {}
        for rule in rules:
            rule_name = rule.get("rule_name")
            if not rule_name:
                continue
            raw = rule.get("from_mac", "")
            if not raw:
                continue
            macs = raw if isinstance(raw, list) else raw.replace("'", " ").split()
            for token in macs:
                token = token.strip().lower()
                if ":" in token and len(token) == 17:
                    out[token] = rule_name
        return out

    @uci_atomic
    def set_device_vpn(self, mac: str, rule_name: str):
        """Add a device (by MAC) to a VPN tunnel's route policy rule.

        Uses ipset for immediate effect plus uci commit for persistence.
        """
        mac = mac.lower()
        existing_tokens = [t.lower() for t in self._policy.from_mac_tokens(rule_name)]
        if mac in existing_tokens:
            return
        ipset_name = self._uci.get(f"route_policy.{rule_name}.from").strip()
        self._uci.add_list(f"route_policy.{rule_name}.from_mac", mac)
        self._uci.commit("route_policy")
        if ipset_name:
            self._ipset.add(ipset_name, mac)

    @uci_atomic
    def remove_device_from_vpn(self, mac: str, rule_name: str):
        """Remove a device (by MAC) from a VPN tunnel's route policy rule.

        Matches the stored MAC token case-insensitively but uses the EXACT
        stored case in ``uci del_list``.
        """
        mac_lower = mac.lower()
        for token in self._policy.from_mac_tokens(rule_name):
            if token.lower() == mac_lower:
                self._uci.del_list(f"route_policy.{rule_name}.from_mac", token)
                self._uci.commit("route_policy")
                ipset_name = self._uci.get(f"route_policy.{rule_name}.from").strip()
                if ipset_name:
                    self._ipset.remove(ipset_name, token)
                    if token != mac_lower:
                        self._ipset.remove(ipset_name, mac_lower)
                return

    # Rebuilds GL's dns_mark MAC lists for every kernel-WG / OpenVPN rule from
    # route_policy from_mac. GL only refreshes /proc/dns_mark/rule<tid>/macs
    # on a vpn-client restart, so after an app-side (re)assignment a device's
    # DNS kept being marked for its *old* group's resolver (seen live: a new
    # Work device couldn't resolve the work domain; a moved phone's old MAC
    # stayed in Trusted's list). Zero-byte writes are no-ops in dns_mark, so
    # each list is cleared with `echo ""` first (see proton-wg-internals.md).
    SYNC_DNS_MARKS_CMD = (
        "for r in $(uci show route_policy 2>/dev/null | "
        "grep -oE '^route_policy\\.fvpn_rule_[0-9a-z_]+=rule' | cut -d. -f2 | cut -d= -f1); do "
        "T=$(uci -q get route_policy.$r.tunnel_id); [ -d /proc/dns_mark/rule$T ] || continue; "
        "M=$(uci -q get route_policy.$r.from_mac | tr ' ' '\\n' | tr A-F a-f | "
        "grep -E '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'); "
        "echo '' > /proc/dns_mark/rule$T/macs; "
        "[ -n \"$M\" ] && echo \"$M\" > /proc/dns_mark/rule$T/macs; "
        "done; true"
    )

    def sync_kernel_dns_marks(self) -> None:
        """Make GL's per-group DNS marking match the route_policy assignments."""
        self._ssh.exec(self.SYNC_DNS_MARKS_CMD)

    @uci_atomic
    def remove_device_from_all_vpn(self, mac: str):
        """Remove a device from ALL Flint VPN Manager route policy rules AND proton-wg ipsets.

        Iterates every fvpn rule, matches the MAC case-insensitively, and
        deletes using the EXACT stored case so UCI del_list succeeds.
        """
        mac_lower = mac.lower()
        mac_upper = mac.upper()
        rules = self._policy.get_flint_vpn_rules()
        any_removed = False
        for rule in rules:
            rule_name = rule.get("rule_name", "")
            if not rule_name:
                continue
            tokens = self._policy.from_mac_tokens(rule_name)
            for token in tokens:
                if token.lower() == mac_lower:
                    self._uci.del_list(f"route_policy.{rule_name}.from_mac", token)
                    ipset_name = self._uci.get(f"route_policy.{rule_name}.from").strip()
                    if ipset_name:
                        self._ipset.remove(ipset_name, token)
                        if token != mac_lower:
                            self._ipset.remove(ipset_name, mac_lower)
                    any_removed = True
                    break
        if any_removed:
            self._uci.commit("route_policy")

        # Also remove from proton-wg ipsets (managed outside route_policy)
        # Check both pwg_mac_ (current) and src_mac_ (legacy) prefixes
        for ipset_name in self._ipset.list_names("pwg_mac_") + self._ipset.list_names("src_mac_"):
            self._ssh.exec(
                f"ipset del {ipset_name} {mac_upper} 2>/dev/null; "
                f"ipset del {ipset_name} {mac_lower} 2>/dev/null; true"
            )
