"""Tests for RouterProtonWG facade."""

from unittest.mock import MagicMock, patch, call

import pytest

from consts import (
    HEALTH_AMBER, HEALTH_CONNECTING, HEALTH_GREEN, HEALTH_RED,
    PROTO_WIREGUARD_TCP, PROTO_WIREGUARD_TLS,
)
from modules.vpn_routing.adapters.outbound.router_proton_wg import RouterProtonWG, PROTON_WG_MARKS


@pytest.fixture
def pwg(uci, ipset, iptables, iproute, service_ctl, alloc_tunnel_id, ssh):
    return RouterProtonWG(uci, ipset, iptables, iproute, service_ctl, alloc_tunnel_id, ssh)


class TestNextProtonWgSlot:
    def test_first_slot_when_all_free(self, pwg, ssh):
        ssh.exec.side_effect = [
            "",  # ip link show (no existing interfaces)
            "",  # ls config files (none)
        ]
        iface, mark, table_num = pwg._next_proton_wg_slot()
        assert iface == "protonwg0"
        assert mark == "0x6000"
        assert table_num == 1006

    def test_skips_used_slot(self, pwg, ssh):
        ssh.exec.side_effect = [
            "protonwg0",  # ip link
            "/etc/fvpn/protonwg/protonwg0.conf\n/etc/fvpn/protonwg/protonwg0.env",
        ]
        iface, mark, table_num = pwg._next_proton_wg_slot()
        assert iface == "protonwg1"
        assert mark == "0x7000"

    def test_raises_when_all_slots_used(self, pwg, ssh):
        ssh.exec.side_effect = [
            "protonwg0\nprotonwg1\nprotonwg2\nprotonwg3",
            "\n".join(
                f"/etc/fvpn/protonwg/protonwg{i}.conf\n/etc/fvpn/protonwg/protonwg{i}.env"
                for i in range(4)
            ),
        ]
        with pytest.raises(RuntimeError, match="4 max"):
            pwg._next_proton_wg_slot()

    def test_reclaims_orphan_interface(self, pwg, ssh):
        """A live interface with no config and no running process gets cleaned up."""
        ssh.exec.side_effect = [
            "protonwg0",  # ip link shows live
            "",            # no config files
            "",            # pidof finds no matching process
            "",            # ip link del
        ]
        iface, mark, _ = pwg._next_proton_wg_slot()
        assert iface == "protonwg0"


class TestUploadProtonWgConfig:
    def test_creates_config_and_ipset(self, pwg, ssh, ipset, alloc_tunnel_id):
        # Use default return_value instead of side_effect to avoid StopIteration
        ssh.exec.return_value = ""
        result = pwg.upload_proton_wg_config(
            profile_name="NL TCP",
            private_key="privkey",
            public_key="pubkey",
            endpoint="1.2.3.4:443",
            socket_type="tcp",
        )
        assert result["tunnel_name"] == "protonwg0"
        assert result["vpn_protocol"] == PROTO_WIREGUARD_TCP
        assert result["mark"] == "0x6000"
        assert result["ipset_name"] == "pwg_mac_100"
        assert result["rule_name"] == "fvpn_pwg_protonwg0"
        # Config files written: .conf, .env, init.d script, .macs
        assert ssh.write_file.call_count == 4
        ipset.create.assert_called_once_with("pwg_mac_100", "hash:mac")

    def test_tls_protocol(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        result = pwg.upload_proton_wg_config(
            "NL TLS", "privkey", "pubkey", "1.2.3.4:443",
            socket_type="tls",
        )
        assert result["vpn_protocol"] == PROTO_WIREGUARD_TLS


class TestStartProtonWgTunnel:
    def test_raises_when_binary_missing(self, pwg, ssh):
        ssh.exec.return_value = "missing"
        with pytest.raises(RuntimeError, match="proton-wg binary not found"):
            pwg.start_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)

    def test_raises_when_interface_does_not_appear(self, pwg, ssh, ipset, iproute):
        # Interface never appears in ip link output
        ssh.exec.return_value = ""
        # Override just the binary check to pass
        call_count = [0]
        orig_return = ""

        def exec_side_effect(cmd, **kw):
            call_count[0] += 1
            if "[ -x" in cmd:
                return "ok"
            return orig_return

        ssh.exec.side_effect = exec_side_effect
        with pytest.raises(RuntimeError, match="did not appear"):
            with patch("time.sleep"):
                pwg.start_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)


class TestStopProtonWgTunnel:
    def test_cleanup_order(self, pwg, ssh, iptables, iproute, uci, service_ctl):
        def exec_side_effect(cmd, **kw):
            # Return PID only for the specific pidof/grep pattern
            if "pidof proton-wg" in cmd and "PROTON_WG_INTERFACE_NAME" in cmd:
                return "12345"
            return ""

        ssh.exec.side_effect = exec_side_effect
        with patch("time.sleep"):
            pwg.stop_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)

        # 1. Remove mangle chain (first call)
        assert iptables.delete_chain.call_args_list[0] == call(
            "mangle", "ROUTE_POLICY", "TUNNEL100_ROUTE_POLICY"
        )
        # 2. Remove ip rules + routes
        iproute.rule_del.assert_called_once_with("0x6000", "0xf000", 1006)
        iproute.route_flush_table.assert_called_once_with(1006)
        # 3. Kill process
        assert any("kill 12345" in str(c) for c in ssh.exec.call_args_list)
        # 4. Delete interface
        iproute.link_delete.assert_called_once_with("protonwg0")
        # 5. Firewall cleanup
        uci.delete.assert_any_call("firewall.fvpn_zone_protonwg0")
        uci.delete.assert_any_call("firewall.fvpn_fwd_protonwg0")
        service_ctl.reload.assert_called_with("firewall")

    def test_cleanup_deletes_per_zone_forwarding(self, pwg, ssh, uci):
        """Per-zone forwarding sections (lan, fvpn_iot, guest) must also be deleted."""
        zones_uci = (
            "firewall.@zone[0]=zone\n"
            "firewall.@zone[0].name='lan'\n"
            "firewall.@zone[1]=zone\n"
            "firewall.@zone[1].name='wan'\n"
            "firewall.@zone[2]=zone\n"
            "firewall.@zone[2].name='guest'\n"
            "firewall.fvpn_iot_zone=zone\n"
            "firewall.fvpn_iot_zone.name='fvpn_iot'\n"
            "firewall.wgclient1=zone\n"
            "firewall.wgclient1.name='wgclient1'\n"
        )

        def exec_side_effect(cmd, **kw):
            if "uci show firewall" in cmd:
                return zones_uci
            return ""

        ssh.exec.side_effect = exec_side_effect
        with patch("time.sleep"):
            pwg.stop_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)

        # Per-zone sections deleted (wan and wgclient* skipped)
        uci.delete.assert_any_call("firewall.fvpn_fwd_protonwg0_lan")
        uci.delete.assert_any_call("firewall.fvpn_fwd_protonwg0_guest")
        uci.delete.assert_any_call("firewall.fvpn_fwd_protonwg0_fvpn_iot")
        # And the legacy single section is still deleted for backward compat
        uci.delete.assert_any_call("firewall.fvpn_fwd_protonwg0")
        # wan and VPN-prefixed zones are NOT touched
        for c in uci.delete.call_args_list:
            assert "fvpn_fwd_protonwg0_wan" not in str(c)
            assert "fvpn_fwd_protonwg0_wgclient" not in str(c)


class TestGetLanSideZones:
    def test_filters_wan_and_vpn_prefixes(self, pwg, ssh):
        ssh.exec.return_value = (
            "firewall.@zone[0]=zone\n"
            "firewall.@zone[0].name='lan'\n"
            "firewall.@zone[1]=zone\n"
            "firewall.@zone[1].name='wan'\n"
            "firewall.guest=zone\n"
            "firewall.guest.name='guest'\n"
            "firewall.fvpn_iot_zone=zone\n"
            "firewall.fvpn_iot_zone.name='fvpn_iot'\n"
            "firewall.wgclient1=zone\n"
            "firewall.wgclient1.name='wgclient1'\n"
            "firewall.fvpn_zone_protonwg0=zone\n"
            "firewall.fvpn_zone_protonwg0.name='protonwg0'\n"
        )
        assert pwg._get_lan_side_zones() == ["fvpn_iot", "guest", "lan"]

    def test_empty_when_uci_returns_nothing(self, pwg, ssh):
        ssh.exec.return_value = ""
        assert pwg._get_lan_side_zones() == []


class TestDeleteProtonWgConfig:
    def test_removes_files_ipset_and_rebuilds(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        pwg.delete_proton_wg_config("protonwg0", 100)
        ipset.destroy.assert_called_once_with("pwg_mac_100")


class TestGetProtonWgHealth:
    def test_red_when_interface_missing(self, pwg, iproute):
        iproute.link_exists.return_value = False
        assert pwg.get_proton_wg_health("protonwg0") == HEALTH_RED

    def test_red_when_interface_down(self, pwg, iproute, ssh):
        iproute.link_exists.return_value = True
        ssh.exec.return_value = "protonwg0: <BROADCAST,MULTICAST> mtu 1420"
        assert pwg.get_proton_wg_health("protonwg0") == HEALTH_RED

    def test_green_with_recent_handshake(self, pwg, iproute, ssh):
        iproute.link_exists.return_value = True
        ssh.exec.return_value = "protonwg0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1420"
        with patch("shared.router.tools.wg_show.parse_handshake_age", return_value=30):
            assert pwg.get_proton_wg_health("protonwg0") == HEALTH_GREEN

    def test_connecting_when_no_handshake(self, pwg, iproute, ssh):
        iproute.link_exists.return_value = True
        ssh.exec.return_value = "protonwg0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1420"
        with patch("shared.router.tools.wg_show.parse_handshake_age", return_value=None):
            assert pwg.get_proton_wg_health("protonwg0") == HEALTH_CONNECTING

    def test_amber_with_stale_handshake(self, pwg, iproute, ssh):
        iproute.link_exists.return_value = True
        ssh.exec.return_value = "protonwg0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1420"
        with patch("shared.router.tools.wg_show.parse_handshake_age", return_value=400):
            assert pwg.get_proton_wg_health("protonwg0") == HEALTH_AMBER


class TestEnsureProtonWgInitd:
    def test_writes_script_and_enables(self, pwg, ssh, service_ctl):
        pwg.ensure_proton_wg_initd()
        ssh.write_file.assert_called_once()
        path = ssh.write_file.call_args[0][0]
        assert path == "/etc/init.d/fvpn-protonwg"
        ssh.exec.assert_called_once_with("chmod +x /etc/init.d/fvpn-protonwg")
        service_ctl.enable.assert_called_once_with("fvpn-protonwg")


class TestUpdateConfigLive:
    def test_writes_and_applies(self, pwg, ssh):
        pwg.update_config_live("protonwg0", "[Interface]\nPrivateKey=x\n")
        ssh.write_file.assert_called_once()
        ssh.exec.assert_called_once_with(
            "wg setconf protonwg0 /etc/fvpn/protonwg/protonwg0.conf"
        )


class TestUpdateTunnelEnv:
    def test_seds_env_file(self, pwg, ssh):
        pwg.update_tunnel_env("protonwg0", 200)
        cmd = ssh.exec.call_args[0][0]
        assert "FVPN_TUNNEL_ID=200" in cmd
        assert "FVPN_IPSET=pwg_mac_200" in cmd


# ── IPv6 Tests ───────────────────────────────────────────────────────────


class TestUploadProtonWgConfigIPv6:
    def test_ipv6_config_has_dual_stack_allowed_ips(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        result = pwg.upload_proton_wg_config(
            profile_name="IPv6 Test",
            private_key="privkey",
            public_key="pubkey",
            endpoint="1.2.3.4:443",
            socket_type="tcp",
            ipv6=True,
        )
        assert result["ipv6"] is True
        # Check .conf was written with ::/0
        conf_write = [c for c in ssh.write_file.call_args_list
                      if c[0][0].endswith(".conf")]
        assert conf_write
        conf_content = conf_write[0][0][1]
        assert "AllowedIPs = 0.0.0.0/0, ::/0" in conf_content
        # Check .env has FVPN_IPV6=1
        env_write = [c for c in ssh.write_file.call_args_list
                     if c[0][0].endswith(".env")]
        assert env_write
        env_content = env_write[0][0][1]
        assert "FVPN_IPV6=1" in env_content

    def test_ipv4_only_config(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        result = pwg.upload_proton_wg_config(
            profile_name="IPv4 Only",
            private_key="privkey",
            public_key="pubkey",
            endpoint="1.2.3.4:443",
            ipv6=False,
        )
        assert result["ipv6"] is False
        conf_write = [c for c in ssh.write_file.call_args_list
                      if c[0][0].endswith(".conf")]
        conf_content = conf_write[0][0][1]
        assert "AllowedIPs = 0.0.0.0/0" in conf_content
        assert "::/0" not in conf_content
        env_write = [c for c in ssh.write_file.call_args_list
                     if c[0][0].endswith(".env")]
        env_content = env_write[0][0][1]
        assert "FVPN_IPV6=0" in env_content


class TestStopProtonWgTunnelIPv6:
    def test_cleanup_includes_ipv6_routing(self, pwg, ssh, iptables, iproute, uci, service_ctl):
        ssh.exec.side_effect = lambda cmd, **kw: (
            "12345" if "pidof proton-wg" in cmd else ""
        )
        with patch("time.sleep"):
            pwg.stop_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)

        # IPv6 routing cleanup should be called
        iproute.rule_del_v6.assert_called_once_with("0x6000", "0xf000", 1006)
        iproute.route_flush_table_v6.assert_called_once_with(1006)


class TestDnsPort:
    """Test _dns_port() static method — port formula: 2000 + (mark >> 12) * 100 + 53."""

    def test_mark_0x6000(self):
        assert RouterProtonWG._dns_port("0x6000") == 2653

    def test_mark_0x7000(self):
        assert RouterProtonWG._dns_port("0x7000") == 2753

    def test_mark_0x9000(self):
        assert RouterProtonWG._dns_port("0x9000") == 2953

    def test_mark_0xf000(self):
        assert RouterProtonWG._dns_port("0xf000") == 3553


class TestCtZone:
    """Test _ct_zone() static method — zone ID = mark as decimal."""

    def test_mark_0x6000(self):
        assert RouterProtonWG._ct_zone("0x6000") == 0x6000

    def test_mark_0x7000(self):
        assert RouterProtonWG._ct_zone("0x7000") == 0x7000

    def test_mark_0xf000(self):
        assert RouterProtonWG._ct_zone("0xf000") == 0xf000


class TestStartProtonWgDnsmasq:
    """Test _start_proton_wg_dnsmasq() sets up dnsmasq config, CT zone, and REDIRECT."""

    def test_query_logging_follows_router_flag(self, pwg, ssh):
        ssh.exec.side_effect = lambda cmd, *a, **k: "y" if "dnsmasq_query_log.on" in cmd else ""
        pwg._start_proton_wg_dnsmasq("protonwg0", "0x6000")
        body = next(c[0][1] for c in ssh.write_file.call_args_list
                    if "dnsmasq.conf.protonwg0" in str(c))
        assert "log-queries=extra" in body
        assert "log-facility=/tmp/fvpn_dnslog_protonwg0.log" in body
        assert body.index("conf-dir=") < body.index("log-facility=")

    def test_query_logging_off_by_default(self, pwg, ssh):
        ssh.exec.return_value = ""
        pwg._start_proton_wg_dnsmasq("protonwg0", "0x6000")
        body = next(c[0][1] for c in ssh.write_file.call_args_list
                    if "dnsmasq.conf.protonwg0" in str(c))
        assert "log-facility=/dev/null" in body and "log-queries" not in body

    def test_creates_dnsmasq_config_and_rules(self, pwg, ssh):
        ssh.exec.return_value = ""
        pwg._start_proton_wg_dnsmasq("protonwg0", "0x6000", dns="10.2.0.1")

        # Should create conf-dir
        exec_calls = [str(c) for c in ssh.exec.call_args_list]
        assert any("mkdir -p /tmp/dnsmasq.d.protonwg0" in c for c in exec_calls)

        # Should write dnsmasq config with correct port (2653 for 0x6000)
        # and bind upstream queries to the protonwg interface
        conf_writes = [c for c in ssh.write_file.call_args_list
                       if "dnsmasq.conf.protonwg0" in str(c)]
        assert conf_writes
        conf_body = conf_writes[0][0][1]
        assert "port=2653" in conf_body
        assert "server=10.2.0.1@protonwg0" in conf_body
        # No resolv-file: upstream goes via the @iface server line
        assert "resolv-file" not in conf_body

        # Should set up CT zone rules (raw table)
        assert any("pre_dns_deal_conn_zone" in c for c in exec_calls)
        assert any("out_dns_deal_conn_zone" in c for c in exec_calls)

        # Should set up DNS REDIRECT rule (nat table)
        assert any("REDIRECT --to-ports 2653" in c for c in exec_calls)


class TestDnsMarkRegistration:
    """Test the /proc/dns_mark/ rule snippets used in mangle_rules.sh."""

    def test_register_cmd_creates_rule_with_mark_and_macs(self):
        cmd = RouterProtonWG._dns_mark_register_cmd("protonwg0", "0x6000", "303")
        # Idempotent create (no-op if rule already exists)
        assert "echo 303 > /proc/dns_mark/create" in cmd
        # Mark + flags
        assert "echo 0x6000 > /proc/dns_mark/rule303/mark" in cmd
        assert "echo 0 > /proc/dns_mark/rule303/mac_flag" in cmd
        assert "echo 1 > /proc/dns_mark/rule303/domain_flag" in cmd
        # MAC list sourced from the persistent .macs file
        assert "/etc/fvpn/protonwg/protonwg0.macs" in cmd
        # Guarded so the script is a no-op when dns_mark.ko is not loaded
        assert "[ -e /proc/dns_mark/create ]" in cmd

    def test_register_cmd_never_uses_clear(self):
        """`/proc/dns_mark/clear` wipes ALL rules — must never appear."""
        cmd = RouterProtonWG._dns_mark_register_cmd("protonwg0", "0x6000", "303")
        assert "/proc/dns_mark/clear" not in cmd

    def test_register_cmd_force_clears_macs_before_populating(self):
        """The dns_mark procfs handler ignores zero-byte writes (verified
        empirically), so ``cat empty_file > .../macs`` would silently fail
        to clear stale MAC entries. The command must do an explicit
        ``echo '' > .../macs`` (single-byte write) BEFORE the cat, so an
        empty .macs file actually drains the kernel rule.

        Regression test for the device-unassign bug where Chromecast
        kept getting its DNS marked through the Streaming tunnel even
        after being removed from the group.
        """
        cmd = RouterProtonWG._dns_mark_register_cmd("protonwg0", "0x6000", "303")
        clear_idx = cmd.find("echo '' > /proc/dns_mark/rule303/macs")
        cat_idx = cmd.find("cat /etc/fvpn/protonwg/protonwg0.macs > /proc/dns_mark/rule303/macs")
        assert clear_idx != -1, "missing explicit clear before cat — would fail to drain on empty .macs"
        assert cat_idx != -1, "missing cat to populate from .macs"
        assert clear_idx < cat_idx, "clear must come BEFORE cat or we'd nuke the just-written content"

    def test_blacklist_default_writes_to_rule100_macs(self):
        cmd = RouterProtonWG._dns_mark_blacklist_default_cmd([
            "/etc/fvpn/protonwg/protonwg0.macs",
            "/etc/fvpn/protonwg/protonwg1.macs",
        ])
        # Concatenates per-tunnel .macs files into rule100/macs
        assert "/etc/fvpn/protonwg/protonwg0.macs" in cmd
        assert "/etc/fvpn/protonwg/protonwg1.macs" in cmd
        assert "/proc/dns_mark/rule100/macs" in cmd
        # Guarded
        assert "[ -d /proc/dns_mark/rule100 ]" in cmd
        # Non-destructive: never clears
        assert "/proc/dns_mark/clear" not in cmd

    def test_blacklist_default_with_no_tunnels_is_noop(self):
        cmd = RouterProtonWG._dns_mark_blacklist_default_cmd([])
        assert cmd == "true"


class TestStopProtonWgDnsmasq:
    """Test _stop_proton_wg_dnsmasq() tears down dnsmasq and iptables rules."""

    def test_kills_dnsmasq_and_removes_rules(self, pwg, ssh):
        ssh.exec.return_value = ""
        pwg._stop_proton_wg_dnsmasq("protonwg0", "0x6000")

        exec_calls = [str(c) for c in ssh.exec.call_args_list]

        # Kills dnsmasq by exact cmdline — never pgrep -f (matches its own shell)
        raw = [c.args[0] for c in ssh.exec.call_args_list]
        assert any("kill" in c and "dnsmasq.conf.protonwg0 '" in c for c in raw)
        assert not any("pgrep" in c for c in exec_calls)

        # Should remove CT zone rules
        assert any("-D pre_dns_deal_conn_zone" in c for c in exec_calls)
        assert any("-D out_dns_deal_conn_zone" in c for c in exec_calls)

        # Should remove DNS REDIRECT
        assert any("-D policy_redirect" in c and "REDIRECT" in c for c in exec_calls)

        # Removes its own files but keeps the conf-dir (adblock / split VPN
        # snippets live there and must survive a reconnect)
        assert any("rm -f" in c and "/var/etc/dnsmasq.conf.protonwg0" in c for c in exec_calls)
        assert not any("dnsmasq.d.protonwg0" in c for c in exec_calls)

    def test_delete_config_removes_conf_dir(self, pwg, ssh):
        ssh.exec.return_value = ""
        pwg.delete_proton_wg_config("protonwg0", 300)
        assert any("rm -rf /tmp/dnsmasq.d.protonwg0" in str(c) for c in ssh.exec.call_args_list)

    def test_start_does_not_self_match(self, pwg, ssh):
        from shared.router.coordination.dnsmasq import standalone_start_shell
        cmd = standalone_start_shell("/var/etc/dnsmasq.conf.protonwg0")
        assert "pgrep" not in cmd and cmd.endswith("|| /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.protonwg0")


class TestEnsureProtonWgInitdIPv6:
    def test_boot_script_includes_ipv6_block(self, pwg, ssh, service_ctl):
        pwg.ensure_proton_wg_initd()
        script = ssh.write_file.call_args[0][1]
        assert "FVPN_IPV6" in script
        assert "ip -6 addr add" in script
        assert "ip -6 route add" in script


# ── MTU / MSS clamp / sysctl persistence ─────────────────────────────────


class TestUploadProtonWgConfigMtu:
    """The .env file persists per-tunnel MTU so start_proton_wg_tunnel and
    rebuild_mangle_rules can apply it without re-deriving from protocol."""

    def _env_content(self, ssh):
        env_writes = [c for c in ssh.write_file.call_args_list
                      if c[0][0].endswith(".env")]
        assert env_writes, "expected .env to be written"
        return env_writes[0][0][1]

    def test_tcp_default_mtu_persisted_to_env(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        pwg.upload_proton_wg_config("NL TCP", "p", "P", "1.2.3.4:443",
                                    socket_type="tcp")
        assert "FVPN_MTU=1380" in self._env_content(ssh)

    def test_tls_default_mtu_persisted_to_env(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        pwg.upload_proton_wg_config("NL TLS", "p", "P", "1.2.3.4:443",
                                    socket_type="tls")
        # The Prime Video bug: wg-tls needs 1320, not the kernel-WG default 1420.
        assert "FVPN_MTU=1320" in self._env_content(ssh)

    def test_explicit_mtu_overrides_default(self, pwg, ssh, ipset):
        ssh.exec.return_value = ""
        pwg.upload_proton_wg_config("custom", "p", "P", "1.2.3.4:443",
                                    socket_type="tls", mtu=1280)
        assert "FVPN_MTU=1280" in self._env_content(ssh)


class TestStartProtonWgTunnelMtu:
    """start_proton_wg_tunnel reads FVPN_MTU from the .env and applies it
    to the live interface, then ensures router-wide sysctl tweaks."""

    def _wire_minimal_start_path(self, ssh, env_content):
        """Build a side_effect that lets start_proton_wg_tunnel reach the
        link-set-up phase deterministically with the given .env content."""
        def exec_side_effect(cmd, **_kw):
            if "[ -x" in cmd:
                return "ok"           # binary present
            if "[ -f " in cmd and ".env" in cmd:
                return "yes"          # env exists, no recovery write
            if cmd.startswith("cat ") and ".env" in cmd:
                return env_content    # env content for MTU/IPv6 read
            if "ip link show" in cmd:
                return "24: protonwg0"  # interface appeared
            if "wg show" in cmd:
                return "peer\t12345"   # handshake present
            return ""
        ssh.exec.side_effect = exec_side_effect

    def test_link_set_mtu_called_with_env_value(self, pwg, ssh, ipset, iproute):
        env = (
            "PROTON_WG_INTERFACE_NAME=protonwg0\n"
            "PROTON_WG_SOCKET_TYPE=tls\n"
            "FVPN_TUNNEL_ID=100\n"
            "FVPN_MARK=0x6000\n"
            "FVPN_IPSET=pwg_mac_100\n"
            "FVPN_IPV6=0\n"
            "FVPN_MTU=1320\n"
        )
        self._wire_minimal_start_path(ssh, env)
        with patch("time.sleep"):
            pwg.start_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)
        iproute.link_set_mtu.assert_called_once_with("protonwg0", 1320)

    def test_falls_back_to_protocol_default_when_env_lacks_mtu(self, pwg, ssh, ipset, iproute):
        """Older envs (pre-MTU support) must keep working — default by socket_type."""
        env = (
            "PROTON_WG_INTERFACE_NAME=protonwg0\n"
            "PROTON_WG_SOCKET_TYPE=tls\n"
            "FVPN_TUNNEL_ID=100\n"
            "FVPN_MARK=0x6000\n"
            "FVPN_IPSET=pwg_mac_100\n"
            "FVPN_IPV6=0\n"
        )
        self._wire_minimal_start_path(ssh, env)
        with patch("time.sleep"):
            pwg.start_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)
        iproute.link_set_mtu.assert_called_once_with("protonwg0", 1320)

    def test_emits_sysctl_drop_in(self, pwg, ssh, ipset, iproute):
        env = (
            "PROTON_WG_INTERFACE_NAME=protonwg0\n"
            "PROTON_WG_SOCKET_TYPE=tcp\n"
            "FVPN_MTU=1380\n"
        )
        self._wire_minimal_start_path(ssh, env)
        with patch("time.sleep"):
            pwg.start_proton_wg_tunnel("protonwg0", "0x6000", 1006, 100)
        sysctl_calls = [c for c in ssh.exec.call_args_list
                        if "/etc/sysctl.d/99-fvpn.conf" in str(c)
                        and "tcp_mtu_probing=1" in str(c)]
        assert sysctl_calls, "expected sysctl drop-in to be written"


class TestEnsureRouterSysctl:
    def test_writes_drop_in_and_applies(self, pwg, ssh):
        pwg.ensure_router_sysctl()
        assert ssh.exec.call_count == 1
        cmd = ssh.exec.call_args[0][0]
        assert "/etc/sysctl.d/99-fvpn.conf" in cmd
        assert "tcp_mtu_probing=1" in cmd
        assert "sysctl -p" in cmd


class TestMssClampHelpers:
    def test_mss_for_mtu_v4(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _mss_for_mtu
        assert _mss_for_mtu(1320, "ip") == 1280
        assert _mss_for_mtu(1380, "ip") == 1340

    def test_mss_for_mtu_v6(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _mss_for_mtu
        assert _mss_for_mtu(1320, "ip6") == 1260

    def test_mss_floor_never_below_v6_minimum(self):
        """A user-supplied tiny MTU still yields at least an IPv6-min-derived MSS."""
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _mss_for_mtu
        # 1280 is the v6 floor; v6 MSS at floor = 1280-60 = 1220
        assert _mss_for_mtu(800, "ip6") == 1220
        assert _mss_for_mtu(800, "ip") == 1240


class TestBuildMssClampCmds:
    def test_emits_v4_and_v6_clamp_per_direction(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _build_mss_clamp_cmds
        tunnels = [("protonwg0", "0x6000", "pwg_mac_100", "100", 1320, True)]
        cmds = _build_mss_clamp_cmds(tunnels)
        joined = "\n".join(cmds)
        # Sweep first (idempotency)
        assert "iptables -t mangle -S FORWARD" in joined
        assert "ip6tables -t mangle -S FORWARD" in joined
        # Both directions, IPv4 + IPv6
        assert "iptables -t mangle -I FORWARD 1 -o protonwg0" in joined
        assert "iptables -t mangle -I FORWARD 1 -i protonwg0" in joined
        assert "ip6tables -t mangle -I FORWARD 1 -o protonwg0" in joined
        assert "ip6tables -t mangle -I FORWARD 1 -i protonwg0" in joined
        # Computed MSS values
        assert "--set-mss 1280" in joined  # v4: 1320-40
        assert "--set-mss 1260" in joined  # v6: 1320-60
        # Tagged for cleanup
        # Hyphen, not space — iptables-save quotes comments with spaces and
        # breaks the sweep loop's word-splitting (real bug from first apply).
        assert "fvpn-mss-protonwg0" in joined

    def test_skips_v6_when_disabled(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _build_mss_clamp_cmds
        tunnels = [("protonwg0", "0x6000", "pwg_mac_100", "100", 1380, False)]
        cmds = _build_mss_clamp_cmds(tunnels)
        joined = "\n".join(cmds)
        # v4 rules present, v6 rules absent
        assert "iptables -t mangle -I FORWARD 1 -o protonwg0" in joined
        assert "ip6tables -t mangle -I FORWARD 1" not in joined

    def test_only_sweeps_when_no_tunnels(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import _build_mss_clamp_cmds
        cmds = _build_mss_clamp_cmds([])
        # Sweep still runs (cleans up stale rules); no add commands
        assert any("-S FORWARD" in c for c in cmds)
        assert not any("-I FORWARD 1" in c for c in cmds)


class TestGlVpnInstanceMarker:
    """GL 4.11 IP conflict check: every protonwgN needs a disabled
    network.<iface> section with gl_vpn_instance=1, managed via UCI only."""

    _FORBIDDEN = ("network reload", "network restart", "ifup", "ifdown",
                  "/etc/init.d/network")

    @classmethod
    def _assert_no_network_reload(cls, *mocks):
        for m in mocks:
            for c in m.mock_calls:
                text = str(c)
                for bad in cls._FORBIDDEN:
                    assert bad not in text, f"forbidden {bad!r} in {text}"

    @staticmethod
    def _multi_cmds(uci):
        return [cmd for c in uci.multi.call_args_list for cmd in c.args[0]]

    def test_builder_ensure(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import build_gl_vpn_instance_marker_cmds
        cmds = build_gl_vpn_instance_marker_cmds(ensure=["protonwg0"])
        assert cmds == [
            "uci set network.protonwg0=interface",
            "uci set network.protonwg0.proto='none'",
            "uci set network.protonwg0.disabled='1'",
            "uci set network.protonwg0.gl_vpn_instance='1'",
            "uci commit network",
            "sync",
        ]

    def test_builder_remove_only_deletes_markers(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import build_gl_vpn_instance_marker_cmds
        cmds = build_gl_vpn_instance_marker_cmds(remove=["protonwg2"])
        assert "uci -q get network.protonwg2.gl_vpn_instance" in cmds[0]
        assert "uci -q delete network.protonwg2" in cmds[0]
        assert cmds[-2:] == ["uci commit network", "sync"]

    def test_builder_empty_is_noop(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import build_gl_vpn_instance_marker_cmds
        assert build_gl_vpn_instance_marker_cmds() == []

    @pytest.mark.parametrize("bad", ["lan", "wan", "protonwg", "protonwg0; reboot", "protonwg0\n", ""])
    def test_builder_rejects_non_protonwg_names(self, bad):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import build_gl_vpn_instance_marker_cmds
        with pytest.raises(ValueError):
            build_gl_vpn_instance_marker_cmds(ensure=[bad])
        with pytest.raises(ValueError):
            build_gl_vpn_instance_marker_cmds(remove=[bad])

    def test_marker_created_on_upload(self, pwg, ssh, uci, ipset):
        ssh.exec.return_value = ""
        pwg.upload_proton_wg_config("NL", "p", "P", "1.2.3.4:443")
        cmds = self._multi_cmds(uci)
        assert "uci set network.protonwg0.gl_vpn_instance='1'" in cmds
        assert "uci set network.protonwg0.disabled='1'" in cmds
        assert "uci commit network" in cmds and "sync" in cmds
        self._assert_no_network_reload(ssh, uci)

    def test_marker_created_on_start_before_address(self, pwg, ssh, uci, ipset, iproute):
        def exec_side_effect(cmd, **_kw):
            if "[ -x" in cmd:
                return "ok"
            if "[ -f " in cmd and ".env" in cmd:
                return "yes"
            if "ip link show" in cmd:
                return "24: protonwg1"
            if "wg show" in cmd:
                return "peer\t12345"
            return ""
        ssh.exec.side_effect = exec_side_effect
        order = []
        uci.multi.side_effect = lambda cmds: order.append(("multi", list(cmds)))
        iproute.addr_add.side_effect = lambda *a: order.append(("addr_add", a))
        with patch("time.sleep"):
            pwg.start_proton_wg_tunnel("protonwg1", "0x7000", 1007, 101)
        marker = [i for i, (k, v) in enumerate(order)
                  if k == "multi" and "uci set network.protonwg1.gl_vpn_instance='1'" in v]
        addr = [i for i, (k, _) in enumerate(order) if k == "addr_add"]
        assert marker and addr and marker[0] < addr[0]
        self._assert_no_network_reload(ssh, uci, iproute)

    def test_marker_removed_on_delete(self, pwg, ssh, uci, ipset):
        ssh.exec.return_value = ""
        pwg.delete_proton_wg_config("protonwg0", 100)
        cmds = self._multi_cmds(uci)
        assert any("uci -q delete network.protonwg0" in c for c in cmds)
        assert not any(c.startswith("uci set network.") for c in cmds)
        self._assert_no_network_reload(ssh, uci)

    def test_reconcile_ensures_all_tunnels_and_drops_free_slots(self, pwg, ssh, uci):
        # protonwg0 + protonwg2 have confs; protonwg3 is a live link without conf
        ssh.exec.return_value = "protonwg0\nprotonwg2\nprotonwg3\nprotonwg0\n"
        ensured = pwg.reconcile_gl_vpn_instance_markers()
        assert ensured == ["protonwg0", "protonwg2", "protonwg3"]
        uci.multi.assert_called_once()
        cmds = uci.multi.call_args.args[0]
        for iface in ensured:
            assert f"uci set network.{iface}.gl_vpn_instance='1'" in cmds
        assert any("uci -q delete network.protonwg1" in c for c in cmds)
        assert not any("delete network.protonwg0" in c for c in cmds)
        assert cmds[-2:] == ["uci commit network", "sync"]
        self._assert_no_network_reload(ssh, uci)

    def test_reconcile_ignores_junk_lines(self, pwg, ssh, uci):
        ssh.exec.return_value = "mangle_rules\nprotonwg1\nwgclient1\n"
        assert pwg.reconcile_gl_vpn_instance_markers() == ["protonwg1"]


class TestStaleChainCleanup:
    """Last proton-wg tunnel gone: only proton-wg chains are removed."""

    LISTING = (
        "TUNNEL100_ROUTE_POLICY\nTUNNEL300_ROUTE_POLICY\nTUNNEL302_ROUTE_POLICY\n"
        "TUNNEL306_ROUTE_POLICY\n@@GL\n"
        "route_policy.fvpn_rule_9001.tunnel_id='300'\n"
        "route_policy.fvpn_rule_9010.tunnel_id='306'\n"
        "route_policy.@default[0].tunnel_id='100'\n"
    )

    def test_keeps_gl_owned_chains(self):
        from modules.vpn_routing.adapters.outbound.router_proton_wg import stale_proton_wg_chains
        assert stale_proton_wg_chains(self.LISTING) == ["TUNNEL302_ROUTE_POLICY"]

    def test_rebuild_without_envs_uses_busybox_grep(self, pwg, ssh, iptables):
        def exec_(cmd, **kw):
            if "ROUTE_POLICY" in cmd and "@@GL" in cmd:
                assert "grep -oP" not in cmd and "grep -o 'TUNNEL[0-9]*_ROUTE_POLICY'" in cmd
                return self.LISTING
            return ""
        ssh.exec.side_effect = exec_
        pwg.rebuild_mangle_rules()
        iptables.delete_chain.assert_called_once_with(
            "mangle", "ROUTE_POLICY", "TUNNEL302_ROUTE_POLICY")
