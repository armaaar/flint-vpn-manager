"""RouterAdblock (dns_filtering router adapter) — blocklist injection into per-tunnel dnsmasq."""

from unittest.mock import MagicMock, patch, call

import pytest

from modules.dns_filtering.adapters.outbound.router_adblock import (
    ADBLOCK_HOSTS_PATH, RouterAdblock, _IFACES_FILE, _SNIPPET_NAME,
)


@pytest.fixture
def adblock(uci, ipset, iptables, service_ctl, ssh):
    return RouterAdblock(uci, ipset, iptables, service_ctl, ssh)


class TestBlocklistCheck:
    def testhas_blocklist_true(self, adblock, ssh):
        ssh.exec.return_value = "5000"
        assert adblock.has_blocklist() is True

    def testhas_blocklist_false(self, adblock, ssh):
        ssh.exec.return_value = "0"
        assert adblock.has_blocklist() is False

    def testhas_blocklist_error(self, adblock, ssh):
        ssh.exec.return_value = "not a number"
        assert adblock.has_blocklist() is False


class TestSyncAdblock:
    def test_empty_ifaces_removes_all(self, adblock, ssh):
        with patch.object(adblock, "_remove_all_snippets") as mock_remove, \
             patch.object(adblock, "_write_firewall_include") as mock_fw:
            adblock.sync_adblock(set())
        mock_remove.assert_called_once()
        mock_fw.assert_called_once_with(set())

    def test_blocklist_empty_removes_all(self, adblock, ssh):
        with patch.object(adblock, "has_blocklist", return_value=False), \
             patch.object(adblock, "_remove_all_snippets") as mock_remove, \
             patch.object(adblock, "_write_firewall_include") as mock_fw:
            adblock.sync_adblock({"wgclient1"})
        mock_remove.assert_called_once()
        mock_fw.assert_called_once_with(set())

    def test_injects_snippets_and_sighup(self, adblock, ssh):
        ifaces = {"wgclient1", "wgclient2"}
        with patch.object(adblock, "has_blocklist", return_value=True), \
             patch.object(adblock, "_read_ifaces_file", return_value=set()), \
             patch.object(adblock, "_sighup_dnsmasq") as mock_hup:
            adblock.sync_adblock(ifaces)
        # Should write snippet to each conf-dir
        exec_calls = [str(c) for c in ssh.exec.call_args_list]
        assert any("dnsmasq.d.wgclient1" in c for c in exec_calls)
        assert any("dnsmasq.d.wgclient2" in c for c in exec_calls)
        # Should write ifaces file
        ssh.write_file.assert_any_call(
            _IFACES_FILE, "wgclient1\nwgclient2\n"
        )
        mock_hup.assert_called_once()

    def test_removes_stale_snippets(self, adblock, ssh):
        """When a tunnel loses adblock, its snippet should be removed."""
        with patch.object(adblock, "has_blocklist", return_value=True), \
             patch.object(adblock, "_read_ifaces_file",
                          return_value={"wgclient1", "wgclient2"}), \
             patch.object(adblock, "_sighup_dnsmasq"):
            adblock.sync_adblock({"wgclient1"})  # wgclient2 no longer needs it
        # Should rm the stale wgclient2 snippet
        exec_calls = [str(c) for c in ssh.exec.call_args_list]
        assert any("rm -f" in c and "wgclient2" in c for c in exec_calls)

    def test_main_dnsmasq_injection(self, adblock, ssh):
        """No-VPN profiles inject into /tmp/dnsmasq.d/ (main)."""
        with patch.object(adblock, "has_blocklist", return_value=True), \
             patch.object(adblock, "_read_ifaces_file", return_value=set()), \
             patch.object(adblock, "_sighup_dnsmasq"):
            adblock.sync_adblock({"main"})
        exec_calls = [str(c) for c in ssh.exec.call_args_list]
        assert any("/tmp/dnsmasq.d/" + _SNIPPET_NAME in c
                    or "dnsmasq.d/fvpn-adblock" in c for c in exec_calls)


class TestUploadBlocklist:
    def test_writes_and_sighups_when_active(self, adblock, ssh):
        with patch.object(adblock, "_read_ifaces_file",
                          return_value={"wgclient1"}), \
             patch.object(adblock, "_sighup_dnsmasq") as mock_hup:
            adblock.upload_blocklist("0.0.0.0 example.com\n")
        ssh.write_file.assert_called_once_with(
            ADBLOCK_HOSTS_PATH, "0.0.0.0 example.com\n"
        )
        mock_hup.assert_called_once()

    def test_no_sighup_when_no_active_ifaces(self, adblock, ssh):
        with patch.object(adblock, "_read_ifaces_file", return_value=set()), \
             patch.object(adblock, "_sighup_dnsmasq") as mock_hup:
            adblock.upload_blocklist("0.0.0.0 example.com\n")
        mock_hup.assert_not_called()


class TestCleanupAdblock:
    def test_full_cleanup(self, adblock, iptables, ipset, uci, ssh, service_ctl):
        with patch.object(adblock, "_remove_all_snippets") as mock_remove, \
             patch.object(adblock, "_cleanup_old_redirect_infra") as mock_old:
            adblock.cleanup_adblock()
        mock_remove.assert_called_once()
        mock_old.assert_called_once()
        uci.delete.assert_called_once_with("firewall.fvpn_adblock")
        uci.commit.assert_called_once_with("firewall")


class TestCleanupOldRedirectInfra:
    def test_removes_legacy_infrastructure(self, adblock, iptables, ipset,
                                           service_ctl, ssh):
        adblock._cleanup_old_redirect_infra()
        iptables.delete_chain.assert_called_once_with(
            "nat", "policy_redirect", "fvpn_adblock"
        )
        ipset.destroy.assert_called_once_with("fvpn_adblock_macs")
        service_ctl.stop.assert_called_with("fvpn-adblock")
        service_ctl.disable.assert_called_with("fvpn-adblock")


class TestRemoveAllSnippets:
    def test_removes_known_dirs_and_sighup(self, adblock, ssh):
        with patch.object(adblock, "_read_ifaces_file",
                          return_value={"wgclient1"}), \
             patch.object(adblock, "_restart_dnsmasq") as mock_restart:
            adblock._remove_all_snippets()
        # Should rm snippets from all known dirs
        rm_calls = [str(c) for c in ssh.exec.call_args_list if "rm -f" in str(c)]
        assert len(rm_calls) >= 1
        # Should write empty ifaces file
        ssh.write_file.assert_called_with(_IFACES_FILE, "")
        mock_restart.assert_called_once()


class TestFirewallInclude:
    def test_writes_script_with_ifaces(self, adblock, ssh, uci):
        adblock._write_firewall_include({"wgclient1", "main"})
        # Should write a shell script
        content = ssh.write_file.call_args_list[0][0][1]
        assert "#!/bin/sh" in content
        assert ADBLOCK_HOSTS_PATH in content
        assert _IFACES_FILE in content
        assert "killall -HUP dnsmasq" in content
        # Should register firewall include
        uci.ensure_firewall_include.assert_called_once()

    def test_writes_empty_script_when_no_ifaces(self, adblock, ssh, uci):
        adblock._write_firewall_include(set())
        content = ssh.write_file.call_args_list[0][0][1]
        assert "#!/bin/sh" in content
        # Should NOT contain injection logic
        assert "killall" not in content


# ── IPv6 Tests ───────────────────────────────────────────────────────────

@pytest.fixture
def ip6tables():
    m = MagicMock()
    m.delete_chain.return_value = None
    return m


@pytest.fixture
def adblock_v6(uci, ipset, iptables, service_ctl, ssh, ip6tables):
    return RouterAdblock(uci, ipset, iptables, service_ctl, ssh, ip6tables=ip6tables)


class TestRestartDnsmasq:
    """_restart_dnsmasq() goes through DnsmasqInstances: GL instances via their
    init script (jailed procd services), standalone ones by exact cmdline."""

    @pytest.fixture(autouse=True)
    def _instances(self, ssh):
        from shared.router.coordination.dnsmasq import DnsmasqInstances
        DnsmasqInstances._reset_rate_limit()

        def exec_(cmd, **kw):
            if cmd.startswith("ls /var/etc/dnsmasq.conf."):
                return ("/var/etc/dnsmasq.conf.cfg01411c\n/var/etc/dnsmasq.conf.wgclient1\n"
                        "/var/etc/dnsmasq.conf.protonwg0\n")
            if "--test" in cmd:
                return "dnsmasq: syntax check OK."
            return ""
        ssh.exec.side_effect = exec_
        yield
        DnsmasqInstances._reset_rate_limit()

    def _calls(self, ssh):
        return [c.args[0] for c in ssh.exec.call_args_list]

    def test_gl_instances_use_init_script(self, adblock, ssh):
        adblock._restart_dnsmasq({"main", "wgclient1"})
        calls = self._calls(ssh)
        assert sum("/etc/init.d/dnsmasq restart" in c for c in calls) == 1
        assert not any("pgrep" in c or "cfg01411c" in c and "kill" in c for c in calls)

    def test_standalone_restarted_by_exact_cmdline(self, adblock, ssh):
        adblock._restart_dnsmasq({"protonwg0"})
        calls = self._calls(ssh)
        kill = next(c for c in calls if "kill" in c)
        assert "/proc/[0-9]*" in kill and "pgrep" not in kill
        assert "'/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.protonwg0 '" in kill
        assert not any("/etc/init.d/dnsmasq restart" in c for c in calls)

    def test_not_rate_limited(self, adblock, ssh):
        adblock._restart_dnsmasq({"main"})
        adblock._restart_dnsmasq({"main"})
        assert sum("/etc/init.d/dnsmasq restart" in c for c in self._calls(ssh)) == 2

    def test_empty_set_does_nothing(self, adblock, ssh):
        adblock._restart_dnsmasq(set())
        ssh.exec.assert_not_called()


class TestCleanupOldRedirectIPv6:
    def test_cleans_both_stacks(self, adblock_v6, iptables, ip6tables,
                                ipset, service_ctl, ssh):
        adblock_v6._cleanup_old_redirect_infra()
        iptables.delete_chain.assert_called_once()
        ip6tables.delete_chain.assert_called_once()


class TestSearchDomains:
    def test_pages_on_the_router(self, adblock, ssh):
        ssh.exec.side_effect = ["42", "a.example\nb.example\n"]
        total, domains = adblock.search_domains("", 10, 2)
        assert (total, domains) == (42, ["a.example", "b.example"])
        assert "tail -n +11 | head -n 2" in ssh.exec.call_args_list[1].args[0]

    def test_search_is_quoted_literal(self, adblock, ssh):
        """The search term reaches the router shell: it must be quoted and
        matched literally (it used to be pasted into ``grep -i '...'``)."""
        ssh.exec.side_effect = ["0", ""]
        adblock.search_domains("x'; reboot; echo '", 0, 10)
        cmd = ssh.exec.call_args_list[0].args[0]
        assert "grep -iF -- 'x'\"'\"'; reboot; echo '\"'\"''" in cmd
