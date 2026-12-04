"""RouterSsh — the SSH transport to the GL.iNet router.

One paramiko client is shared by every thread (Flask requests, background
jobs). Paramiko channels are thread-safe, so ``exec`` runs concurrently;
only *connect / reconnect* (swapping ``_client``) is serialised by a lock.
A global exec lock would freeze the UI for the length of the slowest
command (split-VPN connect ~180s, vpn-client restart ~90s).

Every command passes through ``CommandGuard`` first (see guard.py).

File writes are atomic: content goes to a hidden sibling temp file
(``.<name>.fvpn-tmp`` — dnsmasq ``conf-dir`` skips dotfiles, so a crash
mid-write can never leave a half file that dnsmasq loads) and is then
``mv``-ed over the target. An existing target's mode/owner is preserved
(``cp -p`` first; busybox has no ``stat``).
"""

import os
import posixpath
import shlex
import socket
import subprocess
import tempfile
import threading
from typing import Optional

import paramiko

from shared.router.guard import CommandGuard

# Seconds without output before a sent command is abandoned (never re-sent).
LONG_COMMAND_IDLE = 900

# Dropbear drops large stdin pipes; files at/above this go via scp.
_SCP_THRESHOLD = 1_000_000
_KEEPALIVE_SECONDS = 15
_CONNECT_TIMEOUT = 10


def _tmp_sibling(remote_path: str) -> str:
    d, name = posixpath.split(remote_path)
    return posixpath.join(d, f".{name}.fvpn-tmp")


class RouterSsh:
    """SSH transport: exec / exec_bytes / read_file / write_file / write_bytes."""

    def __init__(
        self,
        host: str,
        password: Optional[str] = None,
        username: str = "root",
        port: int = 22,
        key_filename: Optional[str] = None,
        guard: Optional[CommandGuard] = None,
    ):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.key_filename = key_filename
        self.guard = guard or CommandGuard()
        self._client: Optional[paramiko.SSHClient] = None
        self._connect_lock = threading.Lock()

    # ── Connection ───────────────────────────────────────────────────────

    def _is_alive(self) -> bool:
        client = self._client
        if client is None:
            return False
        try:
            transport = client.get_transport()
        except Exception:
            return False
        return bool(transport is not None and transport.is_active())

    def connect(self):
        """Ensure a live SSH connection (no-op when already connected)."""
        if self._is_alive():
            return
        with self._connect_lock:
            if self._is_alive():
                return
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = {
                "hostname": self.host,
                "port": self.port,
                "username": self.username,
                "timeout": _CONNECT_TIMEOUT,
                "banner_timeout": _CONNECT_TIMEOUT,
                "auth_timeout": _CONNECT_TIMEOUT,
            }
            if self.key_filename:
                kwargs["key_filename"] = self.key_filename
            else:
                if self.password:
                    kwargs["password"] = self.password
                kwargs["look_for_keys"] = True
            client.connect(**kwargs)
            transport = client.get_transport()
            if transport is not None:
                transport.set_keepalive(_KEEPALIVE_SECONDS)
            old, self._client = self._client, client
            if old is not None:
                try:
                    old.close()
                except Exception:
                    pass

    def _drop_client(self, failed: Optional[paramiko.SSHClient]):
        """Forget ``failed`` so the next call reconnects (if nobody already did)."""
        with self._connect_lock:
            if self._client is failed:
                self._client = None
        if failed is not None:
            try:
                failed.close()
            except Exception:
                pass

    def disconnect(self):
        """Close the SSH connection."""
        with self._connect_lock:
            client, self._client = self._client, None
        if client:
            client.close()

    # ── Exec ─────────────────────────────────────────────────────────────

    def _run(self, command: str, timeout: int, stdin_data: Optional[bytes] = None):
        """Run a command. Returns (exit_code, stdout, stderr) bytes.

        Retries once **only if the channel never opened** (stale connection,
        command not sent). Once sent, a command is never re-sent: a retry of
        e.g. ``vpn-client restart`` would run it twice.

        Once sent, we wait for the command to finish like the legacy
        transport did (``vpn-client restart`` takes 90s+ and callers pass the
        default 30). ``timeout`` only bounds opening the channel; reads give
        up after ``max(timeout, LONG_COMMAND_IDLE)`` seconds without output.
        """
        for attempt in range(2):
            self.connect()
            client = self._client
            try:
                stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            except (ConnectionResetError, EOFError, paramiko.SSHException, OSError) as e:
                self._drop_client(client)
                if attempt == 0:
                    continue
                raise RuntimeError(f"SSH connection lost: {e}") from e
            try:
                stdout.channel.settimeout(max(timeout, LONG_COMMAND_IDLE))
                if stdin_data is not None:
                    stdout.channel.sendall(stdin_data)
                    stdout.channel.shutdown_write()
                out = stdout.read()
                err = stderr.read()
                code = stdout.channel.recv_exit_status()
                return code, out, err
            except socket.timeout as e:
                raise RuntimeError(
                    f"Command produced nothing for {max(timeout, LONG_COMMAND_IDLE)}s "
                    f"(not retried): {command[:80]}") from e
            except (ConnectionResetError, EOFError, paramiko.SSHException, OSError) as e:
                self._drop_client(client)
                raise RuntimeError(f"SSH connection lost mid-command (not retried): {e}") from e

    def exec(self, command: str, timeout: int = 30, *, allow_unsafe: tuple[str, ...] = ()) -> str:
        """Execute a command and return stripped stdout.

        Raises ``RuntimeError`` when the exit code is non-zero *and* stderr is
        non-empty (legacy contract callers rely on). Raises
        ``ForbiddenCommandError`` before sending a forbidden command.
        """
        self.guard.check(command, allow_unsafe)
        code, out, err = self._run(command, timeout)
        out_s = out.decode("utf-8", errors="replace").strip()
        err_s = err.decode("utf-8", errors="replace").strip()
        if code != 0 and err_s:
            raise RuntimeError(f"Command failed (exit {code}): {err_s}")
        return out_s

    def exec_bytes(self, command: str, timeout: int = 60) -> bytes:
        """Execute a command and return raw stdout bytes (e.g. ``cat file.gz``).

        Raises ``RuntimeError`` on any non-zero exit code.
        """
        self.guard.check(command)
        code, out, err = self._run(command, timeout)
        if code != 0:
            raise RuntimeError(
                f"Command failed (exit {code}): {err.decode('utf-8', errors='replace').strip()}"
            )
        return out

    # ── Files ────────────────────────────────────────────────────────────

    def write_file(self, remote_path: str, content: str):
        """Write a text file to the router atomically (see ``write_bytes``)."""
        self.write_bytes(remote_path, content.encode("utf-8"))

    def write_bytes(self, remote_path: str, data: bytes):
        """Write a file to the router atomically.

        Small files stream over the SSH channel's stdin; large files go via
        ``scp -O`` (the router has no sftp-server) to the temp sibling. Either
        way the temp file is ``mv``-ed over the target only after a complete
        write, preserving an existing target's mode and owner.
        """
        p = shlex.quote(remote_path)
        t = shlex.quote(_tmp_sibling(remote_path))
        prep = f"{{ [ -e {p} ] && cp -p {p} {t} || : > {t}; }}"
        if len(data) < _SCP_THRESHOLD:
            cmd = f"{prep} && cat > {t} && mv -f {t} {p}"
            self.guard.check(cmd)
            code, _, err = self._run(cmd, 30, stdin_data=data)
            if code != 0:
                self._run(f"rm -f {t}", 10)
                raise RuntimeError(
                    f"write to {remote_path} failed (exit {code}): "
                    f"{err.decode('utf-8', errors='replace').strip()}"
                )
            return
        self.exec(prep)
        self._scp_upload(data, _tmp_sibling(remote_path))
        self.exec(f"mv -f {t} {p}")

    def _scp_upload(self, data: bytes, remote_path: str):
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".tmp", delete=False) as f:
            f.write(data)
            tmp_path = f.name
        try:
            args = [
                "scp", "-O", "-q",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-P", str(self.port),
            ]
            if self.key_filename:
                args += ["-i", self.key_filename]
            args += [tmp_path, f"{self.username}@{self.host}:{remote_path}"]
            result = subprocess.run(args, capture_output=True, timeout=120)
            if result.returncode != 0:
                raise RuntimeError(f"scp failed: {result.stderr.decode(errors='replace')}")
        finally:
            os.unlink(tmp_path)

    def read_file(self, remote_path: str) -> Optional[str]:
        """Read a text file. Returns None if missing or empty.

        Goes through ``self.exec`` on purpose: tests replace ``exec`` on the
        instance and expect file reads to follow.
        """
        try:
            raw = self.exec(f"cat {shlex.quote(remote_path)} 2>/dev/null || true")
        except Exception:
            return None
        return raw if raw else None
