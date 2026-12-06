"""Tests for the split VPN router facade (pure builders + facade calls)."""

import pytest

from modules.split_vpn.adapters.outbound.router_split_vpn import (
    RouterSplitVpn,
    build_ctl_script,
    build_dnsmasq_snippet,
    build_routing_commands,
    normalize_cidr,
    parse_status,
    slot_mark,
    slot_table,
)


class TestHelpers:
    def test_slot_mark_and_table_avoid_used_marks(self):
        # 0x1000-0x5000 vpn-client, 0x6000/7000/9000/f000 proton-wg, 0x8000 bypass
        marks = [slot_mark(i) for i in range(4)]
        assert marks == ["0xa000", "0xb000", "0xc000", "0xd000"]
        assert [slot_table(i) for i in range(4)] == [1010, 1011, 1012, 1013]

    @pytest.mark.parametrize("value,expected", [
        ("10.1.2.3", "10.1.2.3/32"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("10.1.2.3/8", "10.0.0.0/8"),
        ("0.0.0.0/0", None),       # would hijack all of the group's traffic
        ("fd00::/8", None),        # IPv4 only
        ("nonsense", None),
        ("10.0.0.0/8; rm -rf /", None),
    ])
    def test_normalize_cidr(self, value, expected):
        assert normalize_cidr(value) == expected


class TestParseStatus:
    def test_connected(self):
        raw = (
            "Dumping connection Status:\n"
            "STATE:       CONNECTED\n"
            "IPv4:        10.20.30.40\n"
            "GWv4:        10.20.30.1\n"
            "DNSv4:       10.0.0.53 10.0.0.54\n"
            "ROUTESv4:    10.0.0.0/8 172.16.0.0/12 0.0.0.0/0\n"
        )
        st = parse_status(raw)
        assert st["state"] == "CONNECTED"
        assert st["ip"] == "10.20.30.40"
        assert st["dns"] == ["10.0.0.53", "10.0.0.54"]
        # default route dropped
        assert st["routes"] == ["10.0.0.0/8", "172.16.0.0/12"]

    def test_routes_on_continuation_lines(self):
        raw = "STATE: CONNECTED\nROUTESv4:    10.0.0.0/8\n             192.168.50.0/24\nOther: x\n"
        assert parse_status(raw)["routes"] == ["10.0.0.0/8", "192.168.50.0/24"]

    def test_disconnected_and_empty(self):
        assert parse_status("Dumping connection Status:\nSTATE:       DISCONNECTED\n")["state"] == "DISCONNECTED"
        assert parse_status("")["state"] == "DOWN"


class TestRoutingCommands:
    def _inst(self, **kw):
        base = {"slot": 0, "group_ipsets": ["src_mac_305"], "cidrs": ["10.0.0.0/8"],
                "dns_servers": ["10.0.0.53"]}
        base.update(kw)
        return base

    def test_marks_group_traffic_to_destinations(self):
        cmds = build_routing_commands([self._inst()])
        joined = "\n".join(cmds)
        assert ("iptables -t mangle -A FVPN_SPLITVPN -m set --match-set src_mac_305 src "
                "-m set --match-set fvpn_sv0_dst dst -j MARK --set-xmark 0xa000/0xf000") in joined
        assert "ipset add fvpn_sv0_dst 10.0.0.0/8 -exist" in joined
        assert "ip rule add fwmark 0xa000/0xf000 lookup 1010 priority 90" in joined
        assert "iptables -t mangle -I ROUTE_POLICY 1 -j FVPN_SPLITVPN" in joined

    def test_own_source_set_survives_group_tunnel_down(self):
        # GL empties src_mac_<tunnel> while the group's tunnel is down; the
        # slot's own MAC set keeps the work traffic flowing.
        cmds = build_routing_commands([self._inst(src_macs=["AA:BB:CC:DD:EE:01", "bad; reboot"])])
        joined = "\n".join(cmds)
        assert "ipset create fvpn_sv0_src hash:mac -exist" in joined
        assert "ipset add fvpn_sv0_src aa:bb:cc:dd:ee:01 -exist" in joined
        assert "reboot" not in joined
        assert ("iptables -t mangle -A FVPN_SPLITVPN -m set --match-set fvpn_sv0_src src "
                "-m set --match-set fvpn_sv0_dst dst -j MARK --set-xmark 0xa000/0xf000") in joined
        # created only after the old one was destroyed by the per-slot cleanup
        assert cmds.index("ipset destroy fvpn_sv0_src 2>/dev/null; true") < \
            cmds.index("ipset create fvpn_sv0_src hash:mac -exist")

    def test_fails_closed_with_blackhole(self):
        joined = "\n".join(build_routing_commands([self._inst()]))
        assert "ip route add blackhole default metric 10000 table 1010" in joined
        assert "ip route replace default via 10.250.0.2 dev fvsv0h table 1010" in joined

    def test_router_traffic_into_namespace_uses_veth_source(self):
        joined = "\n".join(build_routing_commands([self._inst()]))
        assert ("iptables -t nat -A FVPN_SPLITVPN_NAT -o fvsv0h -m addrtype --src-type LOCAL "
                "! -s 10.250.0.1 -j SNAT --to-source 10.250.0.1") in joined
        assert "iptables -t nat -I POSTROUTING 1 -j FVPN_SPLITVPN_NAT" in joined
        empty = "\n".join(build_routing_commands([]))
        assert "iptables -t nat -X FVPN_SPLITVPN_NAT" in empty

    def test_dns_servers_routed_through_namespace(self):
        joined = "\n".join(build_routing_commands([self._inst()]))
        assert "ip route replace 10.0.0.53/32 via 10.250.0.2 dev fvsv0h" in joined

    def test_dns_servers_outrank_client_marks(self):
        # dnsmasq's upstream query carries the client's mark (dns_mark.ko);
        # 0x8000 (prio 100 → WAN) must not win over the namespace route.
        cmds = build_routing_commands([self._inst(slot=1, dns_servers=["10.0.0.53", "bad"])])
        assert "ip rule add to 10.0.0.53/32 lookup 1011 priority 80" in cmds
        assert not any("bad" in c for c in cmds)
        # removed for every slot first, so a reapply never duplicates it
        cleanup = "while ip rule del priority 80 lookup 1011 2>/dev/null; do :; done"
        assert cmds.index(cleanup) < cmds.index("ip rule add to 10.0.0.53/32 lookup 1011 priority 80")

    def test_cleans_every_slot_and_drops_chains_when_empty(self):
        joined = "\n".join(build_routing_commands([]))
        for mark, table in (("0xa000", 1010), ("0xd000", 1013)):
            assert f"ip rule del fwmark {mark}/0xf000 lookup {table}" in joined
            assert f"ip rule del priority 80 lookup {table}" in joined
        assert "iptables -t mangle -X FVPN_SPLITVPN" in joined
        assert "-I ROUTE_POLICY" not in joined

    def test_skips_unsafe_ipset_names_and_bad_cidrs(self):
        joined = "\n".join(build_routing_commands([
            self._inst(group_ipsets=["src_mac_1; reboot"], cidrs=["0.0.0.0/0", "bad"])
        ]))
        assert "reboot" not in joined
        assert "ipset add fvpn_sv0_dst" not in joined

    def test_rejects_bad_slot(self):
        with pytest.raises(ValueError):
            build_routing_commands([self._inst(slot=7)])


class TestDnsmasqSnippet:
    def test_server_and_ipset_lines(self):
        snippet = build_dnsmasq_snippet([
            {"slot": 1, "domains": ["corp.example", "intra.example."], "dns_servers": ["10.0.0.53"]},
        ])
        assert "server=/corp.example/intra.example/10.0.0.53" in snippet
        assert "ipset=/corp.example/intra.example/fvpn_sv1_dst" in snippet

    def test_entry_without_domains_is_skipped(self):
        snippet = build_dnsmasq_snippet([{"slot": 0, "domains": [], "dns_servers": ["10.0.0.53"]}])
        assert "server=" not in snippet


class TestCtlScript:
    def test_has_lifecycle_actions_and_paths(self):
        script = build_ctl_script()
        for action in ("up)", "start)", "stop)", "down)", "status)"):
            assert action in script
        assert "BIN=/etc/fvpn/splitvpn/bin\n" in script
        assert "$BIN/qemu-x86_64 $BIN/barracudavpn" in script
        assert "table $((1010+$I))" in script
        # secrets arrive on svctl's stdin (from the 0600 tmpfs file), never
        # from the SSH command; the 5.3 daemon is started before the CLI
        assert "read -r PW; read -r OTP" in script
        assert '--serverpwd "$PW" --onetimepwd "$OTP"' in script
        assert "$BIN/barracudavpn-daemon -f -c $DIR" in script
        assert "mount --bind" in script and "RUN=/tmp/fvsv${I}run" in script


class TestFacade:
    def test_connect_feeds_secrets_via_file_not_command_line(self, ssh, uci):
        ssh.exec.return_value = "RC: 0"
        sv = RouterSplitVpn(uci, ssh)
        sv.connect(0, "alice", "s3cret", "123456")

        written = {c.args[0]: c.args[1] for c in ssh.write_file.call_args_list}
        assert written["/tmp/fvsv0.in"] == "s3cret\n123456\n"
        for call in ssh.exec.call_args_list:
            assert "s3cret" not in call.args[0]
            assert "123456" not in call.args[0]
        assert any("/etc/fvpn/splitvpn/svctl.sh start 0 alice < /tmp/fvsv0.in" in c.args[0]
                   for c in ssh.exec.call_args_list)

    def test_connect_rejects_control_characters_in_login(self, ssh, uci):
        with pytest.raises(ValueError):
            RouterSplitVpn(uci, ssh).connect(0, "alice\nreboot", "pw", "1")

    def test_connect_quotes_domain_style_login(self, ssh, uci):
        """AD logins (DOMAIN\\user, odd chars) are allowed but shell-quoted."""
        ssh.exec.return_value = "RC: 0"
        RouterSplitVpn(uci, ssh).connect(0, "CORP\\alice; x", "pw", "1")
        assert any("start 0 'CORP\\alice; x' < /tmp/fvsv0.in" in c.args[0]
                   for c in ssh.exec.call_args_list)

    def test_dnsmasq_not_restarted_when_unchanged(self, ssh, uci):
        snippet = build_dnsmasq_snippet([{"slot": 0, "domains": ["corp.example"], "dns_servers": ["10.0.0.53"]}])

        def exec_(cmd, *a, **k):
            if cmd.startswith("for f in"):
                return "@@FILE /tmp/dnsmasq.d.wgclient2/fvpn-splitvpn.conf\n" + snippet
            return ""

        ssh.exec.side_effect = exec_
        RouterSplitVpn(uci, ssh).apply_routing([{
            "slot": 0, "group_ipsets": ["src_mac_305"], "cidrs": [], "dns_servers": ["10.0.0.53"],
            "domains": ["corp.example"], "dnsmasq_ifaces": ["wgclient2"],
        }])
        assert not any("dnsmasq restart" in c.args[0] for c in ssh.exec.call_args_list)

    def test_apply_routing_empty_removes_include(self, ssh, uci):
        RouterSplitVpn(uci, ssh).apply_routing([])
        uci.delete.assert_called_with("firewall.fvpn_splitvpn")
        uci.ensure_firewall_include.assert_not_called()


class TestClientToml:
    def test_renders_profile_tables(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import build_client_toml
        toml = build_client_toml({"server": "vpn.example.com", "port": 691, "tunnel_mode": "tcp"})
        assert "[profile.Default]" in toml
        assert 'server = "vpn.example.com"' in toml
        assert "serverport = 691" in toml
        assert 'tunnelmode = "TCP"' in toml
        assert 'otpmode = "STATIC"' in toml
        assert 'writedns = "NO"' in toml
        assert 'active_profile = "Default"' in toml
        import tomllib
        parsed = tomllib.loads(toml)
        assert parsed["profile"]["Default"]["dynssa"] == 2

    def test_rejects_injection_in_server(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import build_client_toml
        with pytest.raises(ValueError):
            build_client_toml({"server": 'x"\n[evil]'})


def test_ctl_script_never_passes_shell_functions_to_timeout():
    """`timeout nsx ...` fails: timeout execs a binary, not a shell function."""
    import re
    from modules.split_vpn.adapters.outbound.router_split_vpn import build_ctl_script
    for line in build_ctl_script().splitlines():
        m = re.search(r"\btimeout\s+\d+\s+(\S+)", line)
        if m:
            assert m.group(1) not in ("nsx", "client", "ns_up", "kill_ns", "daemon_up"), line


def test_ctl_script_disables_rp_filter_on_veth():
    """Loose rp_filter (2) dropped work replies (EXDEV via GL's iif-lo rules)."""
    from modules.split_vpn.adapters.outbound.router_split_vpn import build_ctl_script
    script = build_ctl_script()
    assert "echo 0 > /proc/sys/net/ipv4/conf/$H/rp_filter" in script
    assert "echo 2 > /proc/sys/net/ipv4/conf/$H/rp_filter" not in script


class TestPresence:
    RAW = """@@ASSOC
aa:bb:cc:00:00:01  -45 dBm / -95 dBm (SNR 50)  0 ms ago
@@NEIGH
192.168.11.50 dev br-fvpn_work lladdr aa:bb:cc:00:00:01 REACHABLE
192.168.8.50 dev br-lan lladdr aa:aa:aa:aa:aa:01 STALE
192.168.8.51 dev br-lan lladdr aa:aa:aa:aa:aa:02 REACHABLE
@@LEASES
43200 aa:bb:cc:00:00:01 192.168.11.50 WORK-LAPTOP *
@@CT
ipv4 2 tcp 6 300 ESTABLISHED src=192.168.8.51 dst=203.0.113.10 sport=5 dport=691 src=203.0.113.10 dst=10.0.1.2 sport=691 dport=5 [ASSURED] mark=0
ipv4 2 tcp 6 300 ESTABLISHED src=10.250.0.2 dst=203.0.113.10 sport=6 dport=691 src=203.0.113.10 dst=10.0.1.2 sport=691 dport=6 [ASSURED] mark=0
"""

    def test_parse(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import parse_presence
        r = parse_presence(self.RAW, ["aa:bb:cc:00:00:01", "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "bb:bb:bb:bb:bb:bb"],
                           ["203.0.113.10"])
        assert r["aa:bb:cc:00:00:01"] == {"online": True, "ip": "192.168.11.50", "own_tunnel": False}
        assert r["aa:aa:aa:aa:aa:01"]["online"] is False          # STALE != present
        assert r["aa:aa:aa:aa:aa:02"] == {"online": True, "ip": "192.168.8.51", "own_tunnel": True}
        assert r["bb:bb:bb:bb:bb:bb"]["online"] is False

    def test_command_only_greps_gateway(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import build_presence_command
        cmd = build_presence_command(["203.0.113.10", "not-an-ip"])
        assert "dst=(203\\.0\\.113\\.10) " in cmd and "not-an-ip" not in cmd


class TestNetExtender:
    PIN = "e2" * 32

    def test_nx_conf_is_shell_quoted(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import build_nx_conf
        conf = build_nx_conf({"server": "vpn.example.com", "port": 4433,
                              "login_domain": "ad.example.com", "cert_sha256": self.PIN.upper()})
        assert "NX_HOST=vpn.example.com" in conf
        assert "NX_PORT=4433" in conf
        assert "NX_DOMAIN=ad.example.com" in conf
        assert f"NX_PIN={self.PIN}" in conf
        assert build_nx_conf({"server": "vpn.example.com"}).count("NX_PIN=''") == 1

    @pytest.mark.parametrize("cfg", [
        {"server": "vpn.example.com; reboot"},
        {"server": "vpn.example.com", "login_domain": "ad.example.com$(reboot)"},
        {"server": "vpn.example.com", "cert_sha256": "abc"},
        {"server": "vpn.example.com", "port": 70000},
    ])
    def test_nx_conf_rejects_bad_values(self, cfg):
        from modules.split_vpn.adapters.outbound.router_split_vpn import build_nx_conf
        with pytest.raises(ValueError):
            build_nx_conf(cfg)

    def test_normalize_fingerprint(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import normalize_fingerprint
        colon = ":".join(["E2"] * 32)
        assert normalize_fingerprint(colon) == self.PIN
        assert normalize_fingerprint("") == ""
        assert normalize_fingerprint("zz" * 32) is None

    def test_write_config_switches_file_by_type(self, ssh, uci):
        RouterSplitVpn(uci, ssh).write_client_config(1, {"type": "netextender", "server": "vpn.example.com"})
        written = {c.args[0] for c in ssh.write_file.call_args_list}
        assert written == {"/etc/fvpn/splitvpn/sv1/nx.conf"}
        assert any("rm -f" in c.args[0] and "barracudavpn.toml" in c.args[0] for c in ssh.exec.call_args_list)

    def test_ctl_script_nx_branch(self):
        script = build_ctl_script()
        assert "NXB=/etc/fvpn/splitvpn/bin/nx" in script
        assert "is_nx && { nx_start" in script
        # secrets reach the CLI through the pty shell's environment, never the command string
        assert '-p \\"\\$NXPW\\"' in script
        assert "openssl x509 -noout -fingerprint -sha256" in script
        assert 'ERR: server certificate changed' in script

    def test_connect_reports_cert_and_error(self, ssh, uci):
        def exec_(cmd, *a, **k):
            if "svctl.sh start" in cmd:
                return f"CERT: {self.PIN}\nERR: server certificate changed\n"
            return ""
        ssh.exec.side_effect = exec_
        res = RouterSplitVpn(uci, ssh).connect(1, "alice", "pw", "123456", "netextender")
        assert res["cert_sha256"] == self.PIN
        assert res["error"] == "server certificate changed"

    def test_runtime_status_uses_nx_dir(self, ssh, uci):
        ssh.exec.return_value = "abc  nxcli\n"
        assert RouterSplitVpn(uci, ssh).runtime_status("netextender") == {"nxcli": "abc"}
        assert "cd /etc/fvpn/splitvpn/bin/nx" in ssh.exec.call_args.args[0]

    def test_scrub_log_strips_terminal_codes(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import _scrub_log
        assert _scrub_log("\x1b[2KAuthenticating...\r\n") == "Authenticating...\n"


def test_ctl_script_answers_two_step_passcode_prompt():
    script = build_ctl_script()
    assert "grep -q 'I:Input Passcode'" in script and "printf 'I\\n' >&3" in script
    assert "grep -q 'Input the passcode'" in script and "printf '%s\\n' \"$OTP\" >&3" in script


class TestParseNxStatus:
    RAW = """{
\t"server": "vpn.example.com:4433",
\t"proto": "sslvpn",
\t"ipv4": "192.0.2.2",
\t"nameServers": "10.0.0.4,10.0.1.14",
\t"domainSuffixes": "",
\t"routesv4": "0.0.0.0/1,128.0.0.0/1",
\t"tunnelAll": true
}
NetExtender has been connected.

IPv4 Routes     : TunnelAll Mode
"""

    def test_tunnel_all_drops_routes(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import parse_nx_status
        st = parse_nx_status(self.RAW)
        assert st["state"] == "CONNECTED" and st["ip"] == "192.0.2.2"
        assert st["dns"] == ["10.0.0.4", "10.0.1.14"]
        assert st["routes"] == [] and st["tunnel_all"] is True

    def test_split_routes_kept(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import parse_nx_status
        raw = self.RAW.replace("0.0.0.0/1,128.0.0.0/1", "10.0.0.0/16, 10.1.2.0/24").replace("true", "false")
        assert parse_nx_status(raw)["routes"] == ["10.0.0.0/16", "10.1.2.0/24"]

    def test_disconnected(self):
        from modules.split_vpn.adapters.outbound.router_split_vpn import parse_nx_status
        st = parse_nx_status("NetExtender is disconnected.\n")
        assert st["state"] == "DOWN" and st["ip"] == ""
        assert parse_nx_status("STATE:       DOWN")["state"] == "DOWN"


def test_gateway_excluded_from_destinations_and_split_dns():
    cmds = build_routing_commands([{"slot": 1, "group_ipsets": [], "src_macs": [],
                                    "cidrs": ["198.51.100.0/24"], "exclude_ips": ["198.51.100.7", "bad"]}])
    assert "ipset add fvpn_sv1_dst 198.51.100.7/32 nomatch -exist" in cmds
    assert not any("bad" in c for c in cmds)
    snip = build_dnsmasq_snippet([{"slot": 1, "domains": ["corp.example"], "dns_servers": ["10.0.0.4"],
                                   "exclude_hosts": ["vpn.corp.example", "vpn.other.example"]}])
    assert "server=/vpn.corp.example/#" in snip
    assert "vpn.other.example" not in snip


def test_namespace_returns_lan_replies_via_veth_despite_tunnel_all_routes():
    script = build_ctl_script()
    assert "-i $N -j CONNMARK --set-mark 0x1/0x1" in script
    assert "! -i $N -m connmark --mark 0x1/0x1 -j MARK --set-mark 0x1/0x1" in script
    assert "ip rule add fwmark 0x1/0x1 lookup 100 priority 100" in script
    assert "ip route replace default via $HIP dev $N table 100" in script
