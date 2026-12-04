"""RouterMdns: avahi reflector + mDNS INPUT rules (recording fakes)."""

import pytest

from modules.lan_access.adapters.outbound.router_mdns import RouterMdns


@pytest.fixture
def mdns(uci, service_ctl, ssh):
    return RouterMdns(uci, service_ctl, ssh)


class TestSetupMdnsForNetworks:
    def test_enables_avahi_and_adds_firewall_rules(self, mdns, ssh, uci, service_ctl):
        networks = [
            {"zone": "fvpn_iot", "bridge": "br-fvpn_iot"},
        ]
        ssh.exec.side_effect = lambda cmd, **kw: (
            "/usr/sbin/avahi-daemon" if "which" in cmd
            # _ensure_mdns_firewall_rules: parse_show returns a zone with REJECT input
            else "firewall.fvpn_iot_zone=zone\n"
                 "firewall.fvpn_iot_zone.name='fvpn_iot'\n"
                 "firewall.fvpn_iot_zone.input='REJECT'\n"
            if "uci show firewall" in cmd
            else ""
        )
        mdns.setup_mdns_for_networks(networks)
        service_ctl.restart.assert_called_once_with("avahi-daemon", background=True)
        # Should have created a firewall rule for the REJECT zone
        uci.set_type.assert_called()
        uci.commit.assert_called_with("firewall")
        service_ctl.reload.assert_called_with("firewall")

    def test_skips_when_avahi_not_installed(self, mdns, ssh, service_ctl):
        ssh.exec.return_value = ""
        mdns.setup_mdns_for_networks([{"zone": "fvpn_iot", "bridge": "br-fvpn_iot"}])
        service_ctl.restart.assert_not_called()

    def test_skips_firewall_rule_for_accept_zone(self, mdns, ssh, uci, service_ctl):
        networks = [{"zone": "lan", "bridge": "br-lan"}]
        ssh.exec.side_effect = lambda cmd, **kw: (
            "/usr/sbin/avahi-daemon" if "which" in cmd
            else "firewall.cfg0=zone\n"
                 "firewall.cfg0.name='lan'\n"
                 "firewall.cfg0.input='ACCEPT'\n"
            if "uci show firewall" in cmd
            else ""
        )
        mdns.setup_mdns_for_networks(networks)
        # Avahi enabled but no firewall rule needed (lan already accepts)
        service_ctl.restart.assert_called_once_with("avahi-daemon", background=True)
        uci.set_type.assert_not_called()
