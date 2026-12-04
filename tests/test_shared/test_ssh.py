"""RouterSsh transport: guard enforcement, atomic writes, reconnect."""

from unittest.mock import MagicMock

import paramiko
import pytest

from shared.router.guard import ForbiddenCommandError
from shared.router.ssh import RouterSsh


def _channel(out=b"", err=b"", code=0):
    stdout = MagicMock()
    stdout.read.return_value = out
    stdout.channel.recv_exit_status.return_value = code
    stderr = MagicMock()
    stderr.read.return_value = err
    return MagicMock(), stdout, stderr


@pytest.fixture
def ssh():
    s = RouterSsh("192.0.2.1", key_filename="/nonexistent")
    s._client = MagicMock()
    s._client.get_transport.return_value.is_active.return_value = True
    return s


def test_exec_returns_stripped_stdout(ssh):
    ssh._client.exec_command.return_value = _channel(b" ok \n")
    assert ssh.exec("echo ok") == "ok"


def test_exec_raises_on_failure_with_stderr(ssh):
    ssh._client.exec_command.return_value = _channel(b"", b"boom", 1)
    with pytest.raises(RuntimeError, match="boom"):
        ssh.exec("false")


def test_exec_nonzero_without_stderr_returns_stdout(ssh):
    ssh._client.exec_command.return_value = _channel(b"partial", b"", 1)
    assert ssh.exec("grep x f") == "partial"


def test_exec_refuses_forbidden_command(ssh):
    with pytest.raises(ForbiddenCommandError):
        ssh.exec("/etc/init.d/network restart")
    ssh._client.exec_command.assert_not_called()


def test_exec_bytes_returns_raw(ssh):
    ssh._client.exec_command.return_value = _channel(b"\x1f\x8b\x00raw")
    assert ssh.exec_bytes("cat f.gz") == b"\x1f\x8b\x00raw"


def test_exec_bytes_raises_on_nonzero(ssh):
    ssh._client.exec_command.return_value = _channel(b"", b"", 1)
    with pytest.raises(RuntimeError):
        ssh.exec_bytes("cat missing")


def test_write_is_atomic_via_hidden_sibling(ssh):
    chan = _channel()
    ssh._client.exec_command.return_value = chan
    ssh.write_file("/etc/fvpn/x.sh", "echo hi\n")
    cmd = ssh._client.exec_command.call_args[0][0]
    assert "cp -p /etc/fvpn/x.sh /etc/fvpn/.x.sh.fvpn-tmp" in cmd
    assert "cat > /etc/fvpn/.x.sh.fvpn-tmp" in cmd
    assert cmd.endswith("mv -f /etc/fvpn/.x.sh.fvpn-tmp /etc/fvpn/x.sh")
    chan[1].channel.sendall.assert_called_once_with(b"echo hi\n")


def test_write_quotes_paths(ssh):
    ssh._client.exec_command.return_value = _channel()
    ssh.write_file("/tmp/a b", "x")
    cmd = ssh._client.exec_command.call_args[0][0]
    assert "'/tmp/a b'" in cmd and "'/tmp/.a b.fvpn-tmp'" in cmd


def test_write_failure_raises_and_cleans_up(ssh):
    ssh._client.exec_command.side_effect = [_channel(b"", b"no space", 1), _channel()]
    with pytest.raises(RuntimeError, match="no space"):
        ssh.write_file("/etc/fvpn/x", "data")
    assert "rm -f /etc/fvpn/.x.fvpn-tmp" in ssh._client.exec_command.call_args[0][0]


def test_read_file_goes_through_exec(ssh):
    ssh.exec = MagicMock(return_value="content")
    assert ssh.read_file("/etc/x") == "content"
    ssh.exec.assert_called_once_with("cat /etc/x 2>/dev/null || true")


def test_reconnects_once_on_dropped_connection(ssh, monkeypatch):
    dead = ssh._client
    dead.exec_command.side_effect = paramiko.SSHException("gone")
    fresh = MagicMock()
    fresh.get_transport.return_value.is_active.return_value = True
    fresh.exec_command.return_value = _channel(b"ok")

    def fake_connect():
        if ssh._client is None:
            ssh._client = fresh
    monkeypatch.setattr(ssh, "connect", fake_connect)
    assert ssh.exec("echo ok") == "ok"
    dead.close.assert_called()


def test_connect_is_noop_when_alive(ssh, monkeypatch):
    called = MagicMock()
    monkeypatch.setattr(paramiko, "SSHClient", called)
    ssh.connect()
    called.assert_not_called()


def test_timeout_after_send_is_not_retried(ssh):
    """A slow command (vpn-client restart) must never be sent twice."""
    import socket
    _, stdout, stderr = _channel()
    stdout.read.side_effect = socket.timeout()
    ssh._client.exec_command.return_value = (MagicMock(), stdout, stderr)
    with pytest.raises(RuntimeError, match="not retried"):
        ssh.exec("/etc/init.d/vpn-client restart")
    assert ssh._client.exec_command.call_count == 1


def test_connection_lost_after_send_is_not_retried(ssh):
    _, stdout, stderr = _channel()
    stdout.read.side_effect = EOFError()
    client = ssh._client
    client.exec_command.return_value = (MagicMock(), stdout, stderr)
    with pytest.raises(RuntimeError, match="mid-command"):
        ssh.exec("uci commit firewall")
    assert client.exec_command.call_count == 1


def test_sent_command_waits_past_caller_timeout(ssh):
    _, stdout, stderr = _channel(b"done")
    ssh._client.exec_command.return_value = (MagicMock(), stdout, stderr)
    assert ssh.exec("/etc/init.d/vpn-client restart", timeout=30) == "done"
    stdout.channel.settimeout.assert_called_once_with(900)
