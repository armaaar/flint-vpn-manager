"""Files (hash-checked deploy) and Procd (fvpn-* service lifecycle) tools."""

import hashlib
import json
from unittest.mock import MagicMock

import pytest

from shared.router.tools import Files, Procd


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


@pytest.fixture
def ssh():
    m = MagicMock()
    m.exec.return_value = ""
    return m


class TestFiles:
    def test_deploy_writes_when_missing(self, ssh):
        assert Files(ssh).deploy("/etc/fvpn/a/x.sh", "echo\n", mode="755") is True
        ssh.write_bytes.assert_called_once_with("/etc/fvpn/a/x.sh", b"echo\n")
        cmds = [c.args[0] for c in ssh.exec.call_args_list]
        assert "mkdir -p /etc/fvpn/a" in cmds
        assert "chmod 755 /etc/fvpn/a/x.sh" in cmds

    def test_deploy_skips_unchanged_but_repairs_mode(self, ssh):
        def exec_(cmd, *a, **k):
            return _sha("echo\n") if "sha256sum" in cmd else ""
        ssh.exec.side_effect = exec_
        assert Files(ssh).deploy("/etc/fvpn/x.sh", "echo\n", mode="755") is False
        ssh.write_bytes.assert_not_called()
        assert any("chmod 755" in c.args[0] for c in ssh.exec.call_args_list)

    def test_deploy_rewrites_changed(self, ssh):
        ssh.exec.side_effect = lambda cmd, *a, **k: _sha("old") if "sha256sum" in cmd else ""
        assert Files(ssh).deploy("/etc/fvpn/x", b"new") is True
        ssh.write_bytes.assert_called_once()

    def test_remove_tree_refuses_shallow(self, ssh):
        with pytest.raises(ValueError):
            Files(ssh).remove_tree("/tmp")
        Files(ssh).remove_tree("/tmp/fvpn_activity")
        assert ssh.exec.call_args.args[0] == "rm -rf /tmp/fvpn_activity"


class TestProcd:
    def test_rejects_non_fvpn_names(self, ssh):
        with pytest.raises(ValueError):
            Procd(ssh).install("dnsmasq", "x")
        with pytest.raises(ValueError):
            Procd(ssh).remove("firewall")

    def test_install_changed_restarts(self, ssh):
        assert Procd(ssh).install("fvpn-activity", "#!/bin/sh\n") is True
        cmds = [c.args[0] for c in ssh.exec.call_args_list]
        assert any("/etc/init.d/fvpn-activity enable" in c for c in cmds)
        assert any("/etc/init.d/fvpn-activity restart" in c for c in cmds)

    def test_install_unchanged_running_is_noop(self, ssh):
        running = json.dumps({"fvpn-activity": {"instances": {"spool": {"running": True}}}})

        def exec_(cmd, *a, **k):
            if "sha256sum" in cmd:
                return _sha("#!/bin/sh\n")
            if "ubus call service list" in cmd:
                return running
            return ""
        ssh.exec.side_effect = exec_
        assert Procd(ssh).install("fvpn-activity", "#!/bin/sh\n") is False
        cmds = [c.args[0] for c in ssh.exec.call_args_list]
        assert not any("restart" in c or " start" in c for c in cmds)

    def test_install_unchanged_stopped_starts(self, ssh):
        ssh.exec.side_effect = lambda cmd, *a, **k: _sha("s") if "sha256sum" in cmd else ""
        Procd(ssh).install("fvpn-activity", "s")
        assert any("/etc/init.d/fvpn-activity start" in c.args[0] for c in ssh.exec.call_args_list)

    def test_running_instances_parses_ubus(self, ssh):
        ssh.exec.return_value = json.dumps({"fvpn-activity": {"instances": {
            "spool": {"running": True}, "conntrack": {"running": False}}}})
        assert Procd(ssh).running_instances("fvpn-activity") == ["spool"]

    def test_remove(self, ssh):
        Procd(ssh).remove("fvpn-activity")
        cmds = [c.args[0] for c in ssh.exec.call_args_list]
        assert any("stop" in c for c in cmds) and any("disable" in c for c in cmds)
        assert cmds[-1] == "rm -f /etc/init.d/fvpn-activity"
