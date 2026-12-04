"""RouterLanAccess — the lan_access router adapter."""

from unittest.mock import MagicMock, patch

import pytest

from modules.lan_access.adapters.outbound.router_lan_access import (
    RouterLanAccess,
    _band_from_device,
    _count_devices_per_subnet,
)


@pytest.fixture
def lan(uci, iptables, service_ctl, ssh):
    return RouterLanAccess(uci, iptables, service_ctl, ssh)


class TestGetNetworks:
    WIRELESS_OUT = (
        "wireless.mt798611=wifi-device\n"
        "wireless.mt798611.band='2g'\n"
        "wireless.default_2g=wifi-iface\n"
        "wireless.default_2g.device='mt798611'\n"
        "wireless.default_2g.network='lan'\n"
        "wireless.default_2g.mode='ap'\n"
        "wireless.default_2g.ssid='MyWiFi'\n"
        "wireless.default_2g.ifname='ra0'\n"
        "wireless.default_2g.isolate='0'\n"
        "wireless.default_2g.disabled='0'\n"
        "wireless.default_2g.encryption='psk2'\n"
        "wireless.default_2g.key='mypass'\n"
        "wireless.default_2g.hidden='0'\n"
    )
    NETWORK_OUT = (
        "network.lan=interface\n"
        "network.lan.proto='static'\n"
        "network.lan.ipaddr='192.168.8.1'\n"
        "network.lan.netmask='255.255.255.0'\n"
        "network.lan.device='br-lan'\n"
    )
    FIREWALL_OUT = (
        "firewall.zone_lan=zone\n"
        "firewall.zone_lan.name='lan'\n"
        "firewall.zone_lan.network='lan'\n"
    )

    def test_discovers_networks(self, lan, ssh):
        ssh.exec.side_effect = [
            f"{self.WIRELESS_OUT}===SPLIT==={self.NETWORK_OUT}===SPLIT==={self.FIREWALL_OUT}",
            "",  # DHCP leases
        ]
        networks = lan.get_networks()
        assert len(networks) == 1
        assert networks[0]["id"] == "lan"
        assert networks[0]["subnet"] == "192.168.8.0/24"
        assert len(networks[0]["ssids"]) == 1
        assert networks[0]["ssids"][0]["name"] == "MyWiFi"

    def test_skips_wan_and_vpn_zones(self, lan, ssh):
        firewall = (
            "firewall.zone_wan=zone\n"
            "firewall.zone_wan.name='wan'\n"
            "firewall.zone_wgclient1=zone\n"
            "firewall.zone_wgclient1.name='wgclient1'\n"
        )
        ssh.exec.side_effect = [
            f"===SPLIT===\n===SPLIT==={firewall}",
            "",
        ]
        networks = lan.get_networks()
        assert len(networks) == 0


class TestGetZoneForwardings:
    def test_returns_lan_forwardings(self, lan, ssh):
        ssh.exec.return_value = (
            "firewall.fwd_guest_lan=forwarding\n"
            "firewall.fwd_guest_lan.src='guest'\n"
            "firewall.fwd_guest_lan.dest='lan'\n"
            "firewall.fwd_wan=forwarding\n"
            "firewall.fwd_wan.src='lan'\n"
            "firewall.fwd_wan.dest='wan'\n"
        )
        fwds = lan.get_zone_forwardings()
        # Only guest→lan, wan is skipped
        assert len(fwds) == 1
        assert fwds[0]["src"] == "guest"
        assert fwds[0]["dest"] == "lan"


class TestSetZoneForwarding:
    def test_creates_forwarding(self, lan, ssh, service_ctl):
        with patch.object(lan, "get_zone_forwardings", return_value=[]):
            lan.set_zone_forwarding("guest", "lan", True)
        # Should exec uci add forwarding
        assert any("uci add firewall forwarding" in str(c) for c in ssh.exec.call_args_list)
        service_ctl.reload.assert_called_with("firewall")

    def test_removes_forwarding(self, lan, uci, service_ctl):
        with patch.object(lan, "get_zone_forwardings", return_value=[
            {"src": "guest", "dest": "lan", "section": "fwd_guest_lan"}
        ]):
            lan.set_zone_forwarding("guest", "lan", False)
        uci.delete.assert_called_once_with("firewall.fwd_guest_lan")

    def test_rejects_invalid_zone_name(self, lan):
        with pytest.raises(ValueError, match="Invalid zone name"):
            lan.set_zone_forwarding("bad;name", "lan", True)

    def test_noop_when_already_allowed(self, lan, ssh):
        with patch.object(lan, "get_zone_forwardings", return_value=[
            {"src": "guest", "dest": "lan", "section": "fwd_guest_lan"}
        ]):
            lan.set_zone_forwarding("guest", "lan", True)
        ssh.exec.assert_not_called()


class TestSetWifiIsolation:
    def test_enables_isolation(self, lan, uci, service_ctl):
        lan.set_wifi_isolation(["default_2g", "default_5g"], True)
        assert uci.set.call_count == 2
        uci.commit.assert_called_once_with("wireless")
        service_ctl.wifi_reload.assert_called_once()

    def test_empty_sections_is_noop(self, lan, uci, service_ctl):
        lan.set_wifi_isolation([], True)
        uci.set.assert_not_called()
        service_ctl.wifi_reload.assert_not_called()

    def test_rejects_invalid_section(self, lan):
        with pytest.raises(ValueError, match="Invalid wifi section"):
            lan.set_wifi_isolation(["bad;section"], True)


class TestDeviceExceptions:
    def test_apply_exceptions(self, lan, iptables):
        exceptions = [
            {"from_ip": "192.168.8.10", "to_ip": "192.168.9.20", "direction": "both"},
        ]
        with patch.object(lan, "_write_firewall_include"), \
             patch.object(lan, "_apply_lan_route_rules_runtime"):
            lan.apply_device_exceptions(exceptions)
        iptables.ensure_chain.assert_called_once()
        iptables.flush_chain.assert_called_once()
        # Both directions: 2 append calls
        assert iptables.append.call_count == 2

    def test_skips_invalid_ips(self, lan, iptables):
        exceptions = [
            {"from_ip": "192.168.8.10; rm -rf /", "to_ip": "192.168.9.20"},
        ]
        with patch.object(lan, "_write_firewall_include"), \
             patch.object(lan, "_apply_lan_route_rules_runtime"):
            lan.apply_device_exceptions(exceptions)
        # No rules appended for invalid IPs
        iptables.append.assert_not_called()

    def test_apply_exceptions_installs_runtime_ip_rules(self, lan):
        """apply should also push priority-50 ip rules via SSH so the fix
        takes effect immediately, without waiting for firewall reload."""
        with patch.object(lan, "_write_firewall_include"), \
             patch.object(lan, "_apply_lan_route_rules_runtime") as runtime:
            lan.apply_device_exceptions([])
        runtime.assert_called_once()

    def test_cleanup_exceptions(self, lan, iptables, ssh, uci):
        with patch.object(lan, "_remove_lan_route_rules_runtime"):
            lan.cleanup_exceptions()
        iptables.delete_chain.assert_called_once()
        uci.delete.assert_called_once_with("firewall.fvpn_lan_access")

    def test_cleanup_exceptions_strips_ip_rules(self, lan):
        with patch.object(lan, "_remove_lan_route_rules_runtime") as remove:
            lan.cleanup_exceptions()
        remove.assert_called_once()


class TestLanRouteOverride:
    """LAN-destined ip rule override — see RouterLanAccess class comment.

    Without these, vpn-client's priority-100 fwmark rule sends ANY
    0x8000-marked traffic destined to a LAN subnet out via WAN — including
    the router's own dnsmasq DNS replies to unassigned devices. See
    docs/internals/debugging-catalogue.md (cross-bridge LAN exceptions
    incident and the ChromeCast locally-emitted DNS reply incident).
    """

    @staticmethod
    def _two_networks():
        return [
            {"subnet": "192.168.8.0/24", "bridge": "br-lan", "enabled": True},
            {"subnet": "192.168.10.0/24", "bridge": "br-fvpn_iot", "enabled": True},
        ]

    def test_subnets_skips_disabled_networks(self, lan):
        with patch.object(lan, "get_networks", return_value=[
            {"subnet": "192.168.8.0/24", "bridge": "br-lan", "enabled": True},
            {"subnet": "192.168.9.0/24", "bridge": "br-guest", "enabled": False},
        ]):
            subnets = lan._lan_subnets()
        assert subnets == ["192.168.8.0/24"]

    def test_subnets_skips_networks_without_subnet(self, lan):
        with patch.object(lan, "get_networks", return_value=[
            {"subnet": "", "bridge": "br-foo", "enabled": True},
            {"subnet": "192.168.9.0/24", "bridge": "br-guest", "enabled": True},
        ]):
            subnets = lan._lan_subnets()
        assert subnets == ["192.168.9.0/24"]

    def test_runtime_apply_emits_iif_less_rules_per_subnet(self, lan, ssh):
        """One ``to <subnet> lookup 9910`` rule per LAN subnet, no ``iif``.

        Dropping the ``iif`` filter is load-bearing — it's how the rule
        catches locally-emitted packets (the router's own dnsmasq DNS
        replies have ``iif lo``, not a bridge, and the previous
        ``iif br-X`` form silently missed them).
        """
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._apply_lan_route_rules_runtime()
        cmd = ssh.exec.call_args[0][0]
        assert "ip rule add priority 50 to 192.168.10.0/24 lookup 9910" in cmd
        assert "ip rule add priority 50 to 192.168.8.0/24 lookup 9910" in cmd
        # CRITICAL: no ``iif`` selector — would re-introduce the
        # locally-emitted-traffic bug (ChromeCast incident).
        assert " iif " not in cmd
        # Idempotent del-then-add for each subnet
        assert cmd.count("while ip rule del priority 50") == 2
        assert cmd.count("ip rule add priority 50") == 2

    def test_runtime_apply_runs_with_single_network(self, lan, ssh):
        """Single-LAN setups need the override too — locally-emitted DNS
        replies to unassigned devices still get fwmark-routed via WAN
        even when there's only one bridge to deliver them on. (Regression
        guard for the ChromeCast incident.)"""
        with patch.object(lan, "get_networks", return_value=self._two_networks()[:1]):
            lan._apply_lan_route_rules_runtime()
        cmd = ssh.exec.call_args[0][0]
        assert "ip rule add priority 50 to 192.168.8.0/24 lookup 9910" in cmd

    def test_runtime_apply_noop_when_no_networks(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=[]):
            lan._apply_lan_route_rules_runtime()
        ssh.exec.assert_not_called()

    def test_runtime_remove_strips_each_subnet(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._remove_lan_route_rules_runtime()
        cmd = ssh.exec.call_args[0][0]
        assert cmd.count("while ip rule del priority 50") == 2
        # Subnet-only selector — must match the apply form so the dels hit
        assert " iif " not in cmd
        # No add commands in the cleanup path
        assert "ip rule add" not in cmd

    def test_firewall_include_persists_ip_rules(self, lan, ssh):
        """The fw3 include must contain ip-rule statements so they survive
        a router reboot — kernel ip rules are runtime-only state."""
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._write_firewall_include([{
                "from_ip": "192.168.8.10", "to_ip": "192.168.10.20", "direction": "both",
            }])
        script = ssh.write_file.call_args[0][1]
        assert "ip rule add priority 50 to 192.168.10.0/24 lookup 9910" in script
        assert "ip rule add priority 50 to 192.168.8.0/24 lookup 9910" in script
        # Idempotent flush before each add — must NOT have ``iif`` (would
        # mismatch the runtime apply form and leave stale rules in the kernel).
        assert "while ip rule del priority 50 to 192.168.8.0/24 " in script
        assert " iif " not in script

    def test_firewall_include_emits_ip_rules_with_single_network(self, lan, ssh):
        """Single-LAN persistence — same regression guard as the runtime
        apply test. Without this, a reboot would leave a single-LAN setup
        without the override and resurrect the ChromeCast incident."""
        with patch.object(lan, "get_networks", return_value=self._two_networks()[:1]):
            lan._write_firewall_include([])
        script = ssh.write_file.call_args[0][1]
        assert "ip rule add priority 50 to 192.168.8.0/24 lookup 9910" in script

    def test_firewall_include_omits_ip_rules_with_no_networks(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=[]):
            lan._write_firewall_include([])
        script = ssh.write_file.call_args[0][1]
        assert "ip rule add priority 50" not in script


class TestSubnetBroadcastForwarding:
    """bc_forwarding=1 on every LAN bridge — required for cross-subnet
    Wake-on-LAN. Same lifecycle as the priority-50 ip rules: applied
    on every reapply, persisted in the same fw3 include, removed on
    full LAN-access teardown.

    Without it, ``wake_tv(mac, "192.168.10")`` from a host on br-lan
    routes the broadcast packet correctly to br-fvpn_iot but the kernel
    drops it (smurf protection) before flooding it as L2 broadcast,
    so the WoL listener never sees the magic packet. See
    docs/internals/debugging-catalogue.md (Wake-on-LAN cross-subnet
    incident).
    """

    @staticmethod
    def _two_networks():
        return [
            {"subnet": "192.168.8.0/24", "bridge": "br-lan", "enabled": True},
            {"subnet": "192.168.10.0/24", "bridge": "br-fvpn_iot", "enabled": True},
        ]

    def test_bridges_skips_disabled_networks(self, lan):
        with patch.object(lan, "get_networks", return_value=[
            {"subnet": "192.168.8.0/24", "bridge": "br-lan", "enabled": True},
            {"subnet": "192.168.9.0/24", "bridge": "br-guest", "enabled": False},
        ]):
            bridges = lan._lan_bridges()
        assert bridges == ["br-lan"]

    def test_bridges_skips_unsafe_names(self, lan):
        """Defense in depth — bridge names go straight into a sysctl
        command, so reject anything that doesn't match _SAFE_NAME_RE."""
        with patch.object(lan, "get_networks", return_value=[
            {"subnet": "192.168.8.0/24", "bridge": "br-lan", "enabled": True},
            {"subnet": "192.168.9.0/24", "bridge": "br-foo;rm -rf /", "enabled": True},
        ]):
            bridges = lan._lan_bridges()
        assert bridges == ["br-lan"]

    def test_runtime_apply_enables_bc_forwarding_per_bridge(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._apply_bc_forwarding_runtime()
        cmd = ssh.exec.call_args[0][0]
        assert "sysctl -wq net.ipv4.conf.all.bc_forwarding=1" in cmd
        assert 'net.ipv4.conf.br-lan.bc_forwarding=1' in cmd
        assert 'net.ipv4.conf.br-fvpn_iot.bc_forwarding=1' in cmd

    def test_runtime_apply_noop_when_no_networks(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=[]):
            lan._apply_bc_forwarding_runtime()
        ssh.exec.assert_not_called()

    def test_runtime_remove_disables_bc_forwarding_per_bridge(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._remove_bc_forwarding_runtime()
        cmd = ssh.exec.call_args[0][0]
        assert "sysctl -wq net.ipv4.conf.all.bc_forwarding=0" in cmd
        assert 'net.ipv4.conf.br-lan.bc_forwarding=0' in cmd
        assert 'net.ipv4.conf.br-fvpn_iot.bc_forwarding=0' in cmd
        # No ``=1`` anywhere in the cleanup path
        assert "bc_forwarding=1" not in cmd

    def test_firewall_include_persists_bc_forwarding(self, lan, ssh):
        """Sysctl values are not preserved across reboot — the include
        script must restore bc_forwarding=1 on every firewall reload."""
        with patch.object(lan, "get_networks", return_value=self._two_networks()):
            lan._write_firewall_include([])
        script = ssh.write_file.call_args[0][1]
        assert "sysctl -wq net.ipv4.conf.all.bc_forwarding=1" in script
        assert 'net.ipv4.conf.br-lan.bc_forwarding=1' in script
        assert 'net.ipv4.conf.br-fvpn_iot.bc_forwarding=1' in script

    def test_firewall_include_omits_bc_forwarding_with_no_networks(self, lan, ssh):
        with patch.object(lan, "get_networks", return_value=[]):
            lan._write_firewall_include([])
        script = ssh.write_file.call_args[0][1]
        assert "bc_forwarding" not in script

    def test_apply_device_exceptions_invokes_bc_forwarding_apply(
        self, lan, iptables, ssh
    ):
        """``apply_device_exceptions`` is the single entry point both
        unlock and network CRUD funnel through. It must always flip
        bc_forwarding on, regardless of how many exceptions are passed.
        Regression guard: any future refactor that drops this call
        will silently break cross-subnet Wake-on-LAN."""
        with patch.object(lan, "get_networks", return_value=self._two_networks()), \
             patch.object(lan, "_apply_bc_forwarding_runtime") as apply_bc:
            lan.apply_device_exceptions([])
        apply_bc.assert_called_once()

    def test_cleanup_exceptions_invokes_bc_forwarding_remove(
        self, lan, iptables, uci, ssh
    ):
        with patch.object(lan, "get_networks", return_value=self._two_networks()), \
             patch.object(lan, "_remove_bc_forwarding_runtime") as remove_bc:
            lan.cleanup_exceptions()
        remove_bc.assert_called_once()


# Live wireless layout on firmware 4.11.0: the radios diverge. 5G gained a
# mesh backhaul AP (bbss5g, rax3, disabled) and a STA iface (bsta5g), and
# the legacy GL "iot" network still holds slots while disabled.
_WIRELESS_4_11 = """\
wireless.mt798611=wifi-device
wireless.mt798612=wifi-device
wireless.wifi2g=wifi-iface
wireless.wifi2g.device='mt798611'
wireless.wifi2g.mode='ap'
wireless.wifi2g.ifname='ra0'
wireless.wifi5g=wifi-iface
wireless.wifi5g.device='mt798612'
wireless.wifi5g.mode='ap'
wireless.wifi5g.ifname='rax0'
wireless.guest2g=wifi-iface
wireless.guest2g.device='mt798611'
wireless.guest2g.mode='ap'
wireless.guest2g.ifname='ra1'
wireless.guest5g=wifi-iface
wireless.guest5g.device='mt798612'
wireless.guest5g.mode='ap'
wireless.guest5g.ifname='rax1'
wireless.fvpn_iot_2g=wifi-iface
wireless.fvpn_iot_2g.device='mt798611'
wireless.fvpn_iot_2g.mode='ap'
wireless.fvpn_iot_2g.ifname='ra2'
wireless.fvpn_iot_5g=wifi-iface
wireless.fvpn_iot_5g.device='mt798612'
wireless.fvpn_iot_5g.mode='ap'
wireless.fvpn_iot_5g.ifname='rax2'
wireless.iot2g=wifi-iface
wireless.iot2g.device='mt798611'
wireless.iot2g.mode='ap'
wireless.iot2g.ifname='ra2'
wireless.iot2g.disabled='1'
wireless.iot5g=wifi-iface
wireless.iot5g.device='mt798612'
wireless.iot5g.mode='ap'
wireless.iot5g.ifname='rax2'
wireless.iot5g.disabled='1'
wireless.bbss5g=wifi-iface
wireless.bbss5g.device='mt798612'
wireless.bbss5g.mode='ap'
wireless.bbss5g.ifname='rax3'
wireless.bbss5g.disabled='1'
wireless.bsta5g=wifi-iface
wireless.bsta5g.device='mt798612'
wireless.bsta5g.mode='sta'
wireless.bsta5g.ifname='apclix0'
wireless.bsta5g.disabled='1'
"""

_DAT_2G = "/etc/wireless/mediatek/mt7986-ax6000.dbdc.b0.dat"
_DAT_5G = "/etc/wireless/mediatek/mt7986-ax6000.dbdc.b1.dat"


def _fake_router(wireless: str, other_sections: dict | None = None):
    """ssh.exec side effect answering by command instead of call order."""
    other_sections = other_sections or {}
    sent: list[str] = []

    def exec_(cmd, *args, **kwargs):
        sent.append(cmd)
        if cmd.startswith("uci show wireless"):
            return wireless
        for config, raw in other_sections.items():
            if cmd.startswith(f"uci show {config}"):
                return raw
        return ""

    return exec_, sent


def _bssid_cmd(sent: list[str]) -> str:
    return next(c for c in sent if "BssidNum" in c)


class TestCreateNetwork:
    def test_creates_full_infrastructure(self, lan, uci, ssh, service_ctl):
        ssh.exec.side_effect, _ = _fake_router(_WIRELESS_4_11)
        with patch.object(lan, "_reload_wifi_driver"):
            lan.create_network("testnet", "TestSSID", "password123", "192.168.10.1")

        uci.batch_sections.assert_called_once()
        sections = uci.batch_sections.call_args[0][0]
        # Should create: 2x wireless, 1x network, 1x zone, 3x rules (dhcp+dns+mdns), 1x forwarding, 1x dhcp
        assert len(sections) == 9

    def test_picks_free_ifname_per_radio(self, lan, uci, ssh):
        """rax3 belongs to the 4.11 mesh backhaul AP, so 5G must use rax4
        while 2.4G uses ra3 (regression: both radios used the 5G count)."""
        ssh.exec.side_effect, _ = _fake_router(_WIRELESS_4_11)
        with patch.object(lan, "_reload_wifi_driver"):
            lan.create_network("work", "Work-WiFi", "password123", "192.168.11.1")

        sections = dict(uci.batch_sections.call_args[0][0])
        assert sections["wireless.fvpn_work_2g"]["ifname"] == "ra3"
        assert sections["wireless.fvpn_work_5g"]["ifname"] == "rax4"

    def test_sets_bssid_num_independently_per_radio(self, lan, ssh):
        ssh.exec.side_effect, sent = _fake_router(_WIRELESS_4_11)
        with patch.object(lan, "_reload_wifi_driver"):
            lan.create_network("work", "Work-WiFi", "password123", "192.168.11.1")

        cmd = _bssid_cmd(sent)
        # 2.4G: 4 existing APs + new = 5; 5G: 5 existing APs (STA excluded) + new = 6
        assert f"s/^BssidNum=.*/BssidNum=5/' {_DAT_2G}" in cmd
        assert f"s/^BssidNum=.*/BssidNum=6/' {_DAT_5G}" in cmd

    def test_rejects_invalid_zone_id(self, lan):
        with pytest.raises(ValueError, match="Invalid zone ID"):
            lan.create_network("bad;id", "SSID", "pass", "192.168.10.1")

    def test_rejects_invalid_subnet_ip(self, lan):
        with pytest.raises(ValueError, match="Invalid subnet IP"):
            lan.create_network("testnet", "SSID", "pass", "not-an-ip")


class TestDeleteNetwork:
    def test_refuses_builtin_networks(self, lan):
        with pytest.raises(ValueError, match="Cannot delete"):
            lan.delete_network("lan")
        with pytest.raises(ValueError, match="Cannot delete"):
            lan.delete_network("guest")

    def test_deletes_matching_sections(self, lan, ssh):
        ssh.exec.side_effect, sent = _fake_router(_WIRELESS_4_11, {
            "network": "network.fvpn_iot=interface\n",
            "firewall": "firewall.fvpn_iot_zone=zone\n",
            "dhcp": "dhcp.fvpn_iot=dhcp\n",
        })
        with patch.object(lan, "_reload_wifi_driver"):
            lan.delete_network("fvpn_iot")

        final = sent[-1]
        assert "uci -q delete wireless.fvpn_iot_2g" in final
        assert "uci -q delete network.fvpn_iot" in final
        # BssidNum shrinks to what the remaining APs need, per radio:
        # 2.4G keeps ra0, ra1, ra2(iot2g) = 3; 5G keeps rax0-rax3 = 4
        assert f"s/^BssidNum=.*/BssidNum=3/' {_DAT_2G}" in final
        assert f"s/^BssidNum=.*/BssidNum=4/' {_DAT_5G}" in final

    def test_noop_when_no_matching_sections(self, lan, ssh):
        ssh.exec.side_effect, _ = _fake_router("")
        with patch.object(lan, "_reload_wifi_driver") as mock_reload:
            lan.delete_network("fvpn_nonexistent")
        mock_reload.assert_not_called()

    def test_refuses_non_app_network_instead_of_guessing_prefix(self, lan, ssh):
        """'iot' (GL's built-in network) must not be mapped to 'fvpn_iot'."""
        with pytest.raises(ValueError, match="Only networks created"):
            lan.delete_network("iot")
        ssh.exec.assert_not_called()


class TestBandFromDevice:
    def test_2g_by_band_field(self):
        wireless = {"mt798611": {"band": "2g"}}
        assert _band_from_device("mt798611", wireless) == "2.4G"

    def test_5g_by_band_field(self):
        wireless = {"mt798612": {"band": "5g"}}
        assert _band_from_device("mt798612", wireless) == "5G"

    def test_2g_by_device_name(self):
        assert _band_from_device("mt798611", {}) == "2.4G"

    def test_5g_by_device_name(self):
        assert _band_from_device("mt798612", {}) == "5G"

    def test_unknown(self):
        assert _band_from_device("unknown", {}) == ""


class TestCountDevicesPerSubnet:
    def test_counts_correctly(self):
        leases = (
            "1712345678 aa:bb:cc:dd:ee:ff 192.168.8.10 phone\n"
            "1712345679 11:22:33:44:55:66 192.168.8.11 laptop\n"
            "1712345680 77:88:99:00:11:22 192.168.9.10 guest\n"
        )
        net_info = {
            "lan": {"subnet": "192.168.8.0/24"},
            "guest": {"subnet": "192.168.9.0/24"},
        }
        counts = _count_devices_per_subnet(leases, net_info)
        assert counts["192.168.8.0/24"] == 2
        assert counts["192.168.9.0/24"] == 1

    def test_empty_leases(self):
        counts = _count_devices_per_subnet("", {"lan": {"subnet": "192.168.8.0/24"}})
        assert counts["192.168.8.0/24"] == 0


# ── IPv6 Tests ───────────────────────────────────────────────────────────


@pytest.fixture
def ip6tables_mock():
    m = MagicMock()
    m.ensure_chain.return_value = None
    m.flush_chain.return_value = None
    m.append.return_value = None
    m.insert_if_absent.return_value = None
    m.delete_chain.return_value = None
    return m


@pytest.fixture
def lan_v6(uci, iptables, service_ctl, ssh, ip6tables_mock):
    return RouterLanAccess(uci, iptables, service_ctl, ssh, ip6tables=ip6tables_mock)


class TestApplyDeviceExceptionsIPv6:
    def test_creates_chain_in_both_stacks(self, lan_v6, iptables, ip6tables_mock):
        lan_v6.apply_device_exceptions([{
            "from_ip": "192.168.8.100",
            "to_ip": "192.168.9.50",
            "direction": "both",
        }])
        iptables.ensure_chain.assert_called_with("filter", "fvpn_lan_exc")
        ip6tables_mock.ensure_chain.assert_called_with("filter", "fvpn_lan_exc")

    def test_ipv4_rule_only_in_iptables(self, lan_v6, iptables, ip6tables_mock):
        lan_v6.apply_device_exceptions([{
            "from_ip": "192.168.8.100",
            "to_ip": "192.168.9.50",
            "direction": "outbound",
        }])
        # IPv4 address should appear in iptables
        ipt_calls = [str(c) for c in iptables.append.call_args_list]
        assert any("192.168.8.100" in c for c in ipt_calls)
        # IPv4 address should NOT appear in ip6tables
        ip6_calls = [str(c) for c in ip6tables_mock.append.call_args_list]
        assert not any("192.168.8.100" in c for c in ip6_calls)

    def test_ipv6_rule_only_in_ip6tables(self, lan_v6, iptables, ip6tables_mock):
        lan_v6.apply_device_exceptions([{
            "from_ip": "2001:db8::1",
            "to_ip": "2001:db8::2",
            "direction": "outbound",
        }])
        # IPv6 address should appear in ip6tables
        ip6_calls = [str(c) for c in ip6tables_mock.append.call_args_list]
        assert any("2001:db8::1" in c for c in ip6_calls)
        # IPv6 address should NOT appear in iptables
        ipt_calls = [str(c) for c in iptables.append.call_args_list]
        assert not any("2001:db8::1" in c for c in ipt_calls)


class TestCleanupExceptionsIPv6:
    def test_cleans_both_stacks(self, lan_v6, iptables, ip6tables_mock):
        lan_v6.cleanup_exceptions()
        iptables.delete_chain.assert_called_once()
        ip6tables_mock.delete_chain.assert_called_once()


class TestWriteFirewallIncludeIPv6:
    def test_includes_ip6tables_commands(self, lan_v6, ssh):
        lan_v6._write_firewall_include([{
            "from_ip": "192.168.8.100",
            "to_ip": "192.168.9.50",
            "direction": "both",
        }])
        script = ssh.write_file.call_args[0][1]
        assert "iptables -N fvpn_lan_exc" in script
        assert "ip6tables -N fvpn_lan_exc" in script
        assert "ip6tables -C forwarding_rule" in script


class TestSetIpv6:
    def test_enable_sets_uci_fields(self, lan, uci, ssh, service_ctl):
        ssh.exec.return_value = ""  # No existing ip6hints
        lan.set_ipv6("fvpn_iot", True)
        uci.set.assert_any_call("network.fvpn_iot.ip6assign", "64")
        uci.set.assert_any_call("network.fvpn_iot.ip6ifaceid", "::1")
        uci.set.assert_any_call("dhcp.fvpn_iot.dhcpv6", "server")
        uci.set.assert_any_call("dhcp.fvpn_iot.ra", "server")
        uci.commit.assert_called_once_with("network", "dhcp")
        service_ctl.reload.assert_any_call("dnsmasq")
        service_ctl.reload.assert_any_call("firewall")

    def test_disable_removes_uci_fields(self, lan, uci, ssh, service_ctl):
        lan.set_ipv6("fvpn_iot", False)
        uci.delete.assert_any_call("network.fvpn_iot.ip6assign")
        uci.delete.assert_any_call("network.fvpn_iot.ip6hint")
        uci.set.assert_any_call("dhcp.fvpn_iot.dhcpv6", "disabled")
        uci.set.assert_any_call("dhcp.fvpn_iot.ra", "disabled")

    def test_rejects_invalid_section_name(self, lan):
        with pytest.raises(ValueError, match="Invalid"):
            lan.set_ipv6("../etc/passwd", True)


class TestNextIp6Hint:
    def test_skips_used_hints(self, lan, ssh):
        ssh.exec.return_value = (
            "network.lan.ip6hint='0000'\n"
            "network.guest.ip6hint='0001'\n"
        )
        hint = lan._next_ip6hint()
        assert hint == "0002"

    def test_first_hint_when_none_used(self, lan, ssh):
        ssh.exec.return_value = ""
        hint = lan._next_ip6hint()
        assert hint == "0001"


class TestGetNetworksIpv6Field:
    def test_includes_ipv6_enabled(self, lan, ssh, uci):
        # Simulate UCI output with ip6assign on LAN but not IoT
        ssh.exec.return_value = (
            # Wireless
            "wireless.lan_2g=wifi-iface\n"
            "wireless.lan_2g.device='mt798611'\n"
            "wireless.lan_2g.network='lan'\n"
            "wireless.lan_2g.ssid='TestWiFi'\n"
            "wireless.lan_2g.mode='ap'\n"
            "===SPLIT===\n"
            # Network
            "network.lan=interface\n"
            "network.lan.proto='static'\n"
            "network.lan.ipaddr='192.168.8.1'\n"
            "network.lan.netmask='255.255.255.0'\n"
            "network.lan.ip6assign='64'\n"
            "===SPLIT===\n"
            # Firewall
            "firewall.lan_zone=zone\n"
            "firewall.lan_zone.name='lan'\n"
            "firewall.lan_zone.network='lan'\n"
        )
        networks = lan.get_networks()
        assert len(networks) == 1
        assert networks[0]["ipv6_enabled"] is True


class TestReloadWifiDriver:
    def _run(self, lan, ssh, version):
        sent = []

        def exec_(cmd, *a, **k):
            sent.append(cmd)
            return version if cmd.startswith("cat /etc/glversion") else ""

        ssh.exec.side_effect = exec_
        lan._reload_wifi_driver()
        return sent

    def test_firmware_4_11_syncs_and_reboots_instead_of_rmmod(self, lan, ssh):
        """rmmod mt_wifi panicked the router on 4.11 and lost the UCI commit."""
        sent = self._run(lan, ssh, "4.11.0")
        joined = "\n".join(sent)
        assert "sync; (sleep 2; reboot)" in joined
        assert "rmmod" not in joined

    def test_older_firmware_reloads_module_after_sync(self, lan, ssh):
        sent = self._run(lan, ssh, "4.9.0")
        reload_cmd = next(c for c in sent if "rmmod mt_wifi" in c)
        assert "sync; wifi down" in reload_cmd
        assert "reboot" not in reload_cmd


class TestVpnMarkAccept:
    def test_include_script_scopes_mark_accept_to_vpn_tunnels(self, lan, ssh):
        """A blanket 'mark != 0 -> ACCEPT' let VPN-grouped devices reach other
        LAN zones; marked traffic may only be accepted towards VPN tunnels."""
        with patch.object(lan, "get_networks", return_value=[]):
            lan.apply_device_exceptions([])
        script = next(c.args[1] for c in ssh.write_file.call_args_list
                      if c.args[0] == "/etc/fvpn/lan_access_rules.sh")
        accepts = [l for l in script.splitlines() if "-I forwarding_rule -m mark" in l]
        assert accepts, "VPN egress accepts missing"
        assert all(" -o " in l for l in accepts)
        assert any("-o wgclient+" in l for l in accepts)
        assert any("-o protonwg+" in l for l in accepts)
        assert "while iptables -D forwarding_rule -m mark ! --mark 0x0/0xf000 -j ACCEPT" in script


class TestSyncVpnSourceIfs:
    def _lan(self, lan, uci, ssh, current, existing):
        uci.get.return_value = current
        ssh.exec.side_effect = lambda cmd, *a, **k: "\n".join(existing) if cmd.startswith("ubus list") else ""
        return lan

    def test_adds_app_networks_and_drops_stale(self, lan, uci, ssh, service_ctl):
        self._lan(lan, uci, ssh, "iot", ["lan", "guest", "fvpn_iot", "fvpn_work"])
        assert lan.sync_vpn_source_ifs(["fvpn_iot", "fvpn_work"]) is True
        uci.set.assert_called_with("route_policy.global.append_source_if", "fvpn_iot fvpn_work")
        # through ServiceCtl, so it is serialised with every other vpn-client restart
        service_ctl.restart.assert_called_once_with("vpn-client")

    def test_noop_when_already_in_sync(self, lan, uci, ssh):
        self._lan(lan, uci, ssh, "fvpn_iot fvpn_work", ["fvpn_iot", "fvpn_work"])
        assert lan.sync_vpn_source_ifs(["fvpn_iot", "fvpn_work"]) is False
        uci.set.assert_not_called()
        assert not any("vpn-client restart" in c.args[0] for c in ssh.exec.call_args_list)


# ── Facade-level tests ───────────────────────────────────────────────


def _make_facade(uci_sections: dict[str, list[str]] = None):
    """Create a RouterLanAccess with mocked tools.

    uci_sections: mapping of config name -> list of section names returned
    by ``uci show``.  E.g. {"wireless": ["fvpn_iot_ra1"], "firewall": ["fvpn_iot_zone"]}.
    """
    uci_sections = uci_sections or {}
    ssh = MagicMock()

    def _fake_exec(cmd):
        # Handle "uci show <config>" calls
        for config, sections in uci_sections.items():
            if f"uci show {config}" in cmd:
                return "\n".join(f"{config}.{s}=section" for s in sections)
        # BssidNum check
        if "cat" in cmd and ".dat" in cmd:
            return "BssidNum=2"
        return ""

    ssh.exec.side_effect = _fake_exec
    uci = MagicMock()
    iptables = MagicMock()
    service_ctl = MagicMock()
    return RouterLanAccess(uci, iptables, service_ctl, ssh)


class TestFacadeDeleteNetwork:
    def test_prefixed_zone_id_matches_sections(self):
        """Regression: passing 'fvpn_iot' should NOT double-prefix to 'fvpn_fvpn_iot'."""
        facade = _make_facade({
            "wireless": ["fvpn_iot_ra1"],
            "network": ["fvpn_iot"],
            "firewall": ["fvpn_iot_zone"],
            "dhcp": ["fvpn_iot"],
        })
        facade.delete_network("fvpn_iot")

        # The commit+delete call is second-to-last (last is wifi driver reload)
        all_calls = [c[0][0] for c in facade._ssh.exec.call_args_list]
        delete_cmd = next(c for c in all_calls if "uci -q delete" in c)
        assert "fvpn_iot" in delete_cmd

    def test_bare_zone_id_is_refused(self):
        """A bare 'iot' must not be expanded to 'fvpn_iot': on GL firmware
        'iot' is a different (built-in) network than the app's fvpn_iot."""
        facade = _make_facade({
            "wireless": ["fvpn_iot_ra1"],
            "network": [],
            "firewall": [],
            "dhcp": [],
        })
        with pytest.raises(ValueError, match="Only networks created"):
            facade.delete_network("iot")
        assert not any("uci -q delete" in c[0][0] for c in facade._ssh.exec.call_args_list)

    def test_rejects_builtin_zones(self):
        facade = _make_facade()
        with pytest.raises(ValueError, match="Cannot delete built-in"):
            facade.delete_network("lan")
        with pytest.raises(ValueError, match="Cannot delete built-in"):
            facade.delete_network("guest")

    def test_no_matching_sections_returns_silently(self):
        facade = _make_facade({
            "wireless": [], "network": [], "firewall": [], "dhcp": [],
        })
        facade.delete_network("fvpn_iot")
        # Should not crash; no uci delete commands issued
