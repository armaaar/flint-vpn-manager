"""Router-resource coordinators: tunnel IDs, uci lock, dnsmasq instances."""

import threading
from unittest.mock import MagicMock

import pytest

from shared.router.coordination import tunnel_ids
from shared.router.coordination.dnsmasq import (
    QUERY_LOG_FLAG,
    STANDALONE_LOG_SHELL,
    DnsmasqInstances,
    standalone_log_lines,
)
from shared.router.coordination.uci_lock import uci_atomic, uci_transaction


# ── Tunnel IDs ───────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _reset():
    tunnel_ids._clear_reservations()
    DnsmasqInstances._reset_rate_limit()
    yield
    tunnel_ids._clear_reservations()
    DnsmasqInstances._reset_rate_limit()


def test_concurrent_allocations_get_distinct_ids():
    ssh = MagicMock()
    ssh.exec.return_value = ""  # nothing on the router yet
    got = []
    threads = [threading.Thread(target=lambda: got.append(tunnel_ids.next_tunnel_id(ssh)))
               for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got) == [300, 301, 302, 303, 304]


def test_reservation_expires(monkeypatch):
    ssh = MagicMock()
    ssh.exec.return_value = ""
    clock = [1000.0]
    monkeypatch.setattr(tunnel_ids.time, "monotonic", lambda: clock[0])
    assert tunnel_ids.next_tunnel_id(ssh) == 300
    clock[0] += tunnel_ids.RESERVATION_SECONDS + 1
    assert tunnel_ids.next_tunnel_id(ssh) == 300


def test_router_ids_still_excluded():
    ssh = MagicMock()
    ssh.exec.side_effect = lambda cmd, *a, **k: "300\n301" if "route_policy" in cmd else ""
    assert tunnel_ids.next_tunnel_id(ssh) == 302


def test_uci_transaction_is_reentrant():
    with uci_transaction():
        with uci_transaction():
            pass


# ── Dnsmasq ──────────────────────────────────────────────────────────────

LS = ("/var/etc/dnsmasq.conf.cfg01411c\n/var/etc/dnsmasq.conf.wgclient1\n"
      "/var/etc/dnsmasq.conf.protonwg0\n")


@pytest.fixture
def router():
    ssh = MagicMock()
    sent = []

    def exec_(cmd, *a, **k):
        sent.append(cmd)
        if cmd.startswith("ls /var/etc/dnsmasq.conf."):
            return LS
        if "--test" in cmd:
            return "dnsmasq: syntax check OK."
        return ""
    ssh.exec.side_effect = exec_
    uci = MagicMock()
    return ssh, uci, sent


def test_list_classifies_instances(router):
    ssh, uci, _ = router
    insts = {i.name: i for i in DnsmasqInstances(ssh, uci).list()}
    assert set(insts) == {"cfg01411c", "wgclient1", "protonwg0"}
    assert insts["protonwg0"].standalone and not insts["wgclient1"].standalone
    assert insts["wgclient1"].log_path == "/tmp/fvpn_dnslog_wgclient1.log"


def test_enable_uses_uci_for_gl_and_config_lines_for_standalone(router):
    ssh, uci, sent = router
    result = DnsmasqInstances(ssh, uci).set_query_logging(True)
    uci.set.assert_any_call("dhcp.wgclient1.logqueries", "1")
    uci.set.assert_any_call("dhcp.cfg01411c.logfacility", "/tmp/fvpn_dnslog_cfg01411c.log")
    uci.commit.assert_called_once_with("dhcp")
    assert any(QUERY_LOG_FLAG in c and ": >" in c for c in sent)
    # no conf-dir snippet: jailed GL instances can't open such a path
    assert not any("dnsmasq.d" in c for c in sent)
    sed = next(c for c in sent if c.startswith("sed -i") and "protonwg0" in c)
    assert "log-queries=extra" in sed
    assert result == {"gl": True, "protonwg0": True}
    assert any("/etc/init.d/dnsmasq restart" in c for c in sent)


def test_standalone_restart_matches_exact_cmdline(router):
    ssh, uci, sent = router
    DnsmasqInstances(ssh, uci).set_query_logging(True)
    kill = next(c for c in sent if "/proc/[0-9]*" in c)
    assert "'/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.protonwg0 '" in kill
    assert "pgrep" not in kill


def test_standalone_restart_refuses_bad_config(router):
    ssh, uci, sent = router
    ssh.exec.side_effect = lambda cmd, *a, **k: (
        LS if cmd.startswith("ls ") else
        "dnsmasq: bad option at line 3" if "--test" in cmd else "")
    with pytest.raises(RuntimeError, match="--test"):
        DnsmasqInstances(ssh, uci).set_query_logging(True)


def test_disable_removes_uci_options_flag_and_logs(router):
    ssh, uci, sent = router
    DnsmasqInstances(ssh, uci).set_query_logging(False)
    uci.delete.assert_any_call("dhcp.wgclient1.logqueries")
    assert any(c == f"rm -f {QUERY_LOG_FLAG}" for c in sent)
    assert sent[-1] == "rm -f /tmp/fvpn_dnslog_*.log"


def test_restarts_are_rate_limited(router):
    ssh, uci, sent = router
    clock = [0.0]
    d = DnsmasqInstances(ssh, uci, clock=lambda: clock[0], min_restart_interval=30)
    assert d.restart_gl() is True
    clock[0] = 10
    assert d.restart_gl() is False
    clock[0] = 40
    assert d.restart_gl() is True


def test_health_compares_against_flag(router):
    ssh, uci, _ = router

    def exec_(cmd, *a, **k):
        if cmd.startswith("ls "):
            return LS
        if QUERY_LOG_FLAG in cmd:
            return "y"
        if "grep -c '^log-queries'" in cmd:
            return "1"
        return ""
    ssh.exec.side_effect = exec_
    uci.get.side_effect = lambda k: "1" if "cfg01411c" in k else ""
    health = DnsmasqInstances(ssh, uci).query_logging_health()
    assert health == {"cfg01411c": True, "wgclient1": False, "protonwg0": True}


def test_standalone_log_lines():
    assert standalone_log_lines("protonwg0", False) == "log-facility=/dev/null\n"
    on = standalone_log_lines("protonwg0", True)
    assert "log-queries=extra" in on and "/tmp/fvpn_dnslog_protonwg0.log" in on
    assert QUERY_LOG_FLAG in STANDALONE_LOG_SHELL and "$iface" in STANDALONE_LOG_SHELL


def test_uci_atomic_serialises_with_open_transactions():
    """A decorated set→commit method waits while another thread stages."""
    order = []
    staged = threading.Event()

    @uci_atomic
    def commit_other():
        order.append("other-commit")

    def stager():
        with uci_transaction():
            order.append("stage")
            staged.set()
            t2.start()
            t2.join(0.2)          # other thread must still be blocked
            order.append("commit")

    t2 = threading.Thread(target=commit_other)
    t1 = threading.Thread(target=stager)
    t1.start(); t1.join(); t2.join()
    assert order == ["stage", "commit", "other-commit"]


def test_uci_tool_sequences_take_the_lock():
    from shared.router.tools.uci import Uci
    seen = []

    class Ssh:
        def exec(self, cmd, **kw):
            seen.append(uci_lock_held())
            return ""

    def uci_lock_held():
        from shared.router.coordination import uci_lock
        return uci_lock._UCI_LOCK._is_owned()

    u = Uci(Ssh())
    u.commit("firewall")
    u.multi(["uci set a.b=c", "uci commit a"])
    u.ensure_firewall_include("x", "/etc/x.sh")
    assert seen and all(seen)


class TestIpv6Forward:
    def _fw(self, exists):
        from shared.router.coordination.ipv6_forward import Ipv6Forward
        ssh, uci = MagicMock(), MagicMock()
        ssh.exec.side_effect = lambda cmd, **kw: "y" if exists and cmd.startswith("[ -f") else ""
        return Ipv6Forward(ssh, uci), ssh, uci

    def test_script_lists_tunnel_accepts(self):
        from shared.router.coordination.ipv6_forward import build_script
        s = build_script([("0x6000", "protonwg0")])
        assert "ip6tables -P FORWARD DROP" in s
        assert s.strip().endswith("--mark 0x6000/0xf000 -o protonwg0 -j ACCEPT")

    def test_unlock_does_not_clobber_selective_script(self):
        fw, ssh, uci = self._fw(exists=True)
        fw.ensure_present()
        ssh.write_file.assert_not_called()
        uci.ensure_firewall_include.assert_called_once()

    def test_unlock_installs_base_when_missing(self):
        fw, ssh, uci = self._fw(exists=False)
        fw.ensure_present()
        path, body = ssh.write_file.call_args.args
        assert path == "/etc/fvpn/ipv6_forward.sh" and "-j ACCEPT" in body and "-o " not in body


class TestChainOrder:
    def test_script_orders_heads_top_down(self):
        from shared.router.coordination.chain_order import build_script
        s = build_script()
        fwd = [l for l in s.splitlines() if l.startswith("head_jump iptables filter FORWARD")]
        # inserted bottom-up at position 1 → NOINT ends on top
        assert fwd == ["head_jump iptables filter FORWARD FVPN_SPLITVPN_FWD",
                       "head_jump iptables filter FORWARD FVPN_NOINT"]
        assert "grep -P" not in s and "pgrep" not in s

    def test_install_moves_include_last(self):
        from shared.router.coordination.chain_order import ChainOrder
        ssh, uci = MagicMock(), MagicMock()
        ssh.exec.side_effect = lambda cmd, **kw: (
            "firewall.fvpn_splitvpn=include" if "=include$" in cmd else "")
        ChainOrder(ssh, uci).install()
        uci.reorder.assert_called_once_with("firewall.fvpn_chain_order", 9999)

    def test_new_includes_keep_chain_order_last(self):
        from shared.router.tools.uci import Uci
        ssh = MagicMock(); ssh.exec.return_value = ""
        Uci(ssh).ensure_firewall_include("fvpn_x", "/etc/fvpn/x.sh")
        cmd = ssh.exec.call_args.args[0]
        assert "uci reorder firewall.fvpn_chain_order=9999" in cmd
        assert cmd.index("reorder") < cmd.index("uci commit firewall")


class TestFirewallReloadCoalescing:
    def test_concurrent_requests_share_runs(self):
        import time as _t
        from shared.router.coordination.firewall_reload import CoalescingRunner
        runner = CoalescingRunner()
        runs = []
        gate = threading.Event()

        def action():
            runs.append(_t.monotonic())
            if len(runs) == 1:
                gate.wait(1)   # hold the first reload while others queue up

        first = threading.Thread(target=runner.run, args=(action,))
        first.start()
        _t.sleep(0.05)
        others = [threading.Thread(target=runner.run, args=(action,)) for _ in range(5)]
        for t in others:
            t.start()
        _t.sleep(0.05)
        gate.set()
        for t in [first, *others]:
            t.join(2)
        assert len(runs) == 2   # the running one + one shared by all five waiters

    def test_sequential_requests_each_run(self):
        from shared.router.coordination.firewall_reload import CoalescingRunner
        runner, runs = CoalescingRunner(), []
        runner.run(lambda: runs.append(1))
        runner.run(lambda: runs.append(2))
        assert runs == [1, 2]


def test_vpn_client_restarts_go_through_the_runner(monkeypatch):
    from shared.router.coordination import firewall_reload
    from shared.router.tools.service_ctl import ServiceCtl
    seen = []
    monkeypatch.setattr(firewall_reload.VPN_CLIENT_RESTARTS, "run", lambda act: (seen.append(1), act()))
    ssh = MagicMock(); ssh.exec.return_value = ""
    ServiceCtl(ssh).restart("vpn-client")
    ServiceCtl(ssh).restart("dnsmasq")
    assert seen == [1] and ssh.exec.call_count == 2
