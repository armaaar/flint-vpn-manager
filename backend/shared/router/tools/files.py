"""Files tool — idempotent, hash-checked file deployment on the router.

``deploy`` compares the local content's sha256 with the router copy and
only writes (atomically, via ``SshExecutor.write_bytes``) when they differ,
so unlock / enable paths can call it every time without rewriting files
or restarting the services that read them.
"""

from __future__ import annotations

import hashlib
import shlex
from typing import TYPE_CHECKING, Optional, Union

if TYPE_CHECKING:
    from shared.router.tools import SshExecutor


def _q(path: str) -> str:
    return shlex.quote(path)


class Files:
    """File operations on the router (busybox-safe)."""

    def __init__(self, ssh: SshExecutor):
        self._ssh = ssh

    def sha256(self, path: str) -> Optional[str]:
        """sha256 of a router file, or None when it doesn't exist."""
        out = self._ssh.exec(
            f"[ -f {_q(path)} ] && sha256sum {_q(path)} | cut -d' ' -f1 || true"
        ).strip()
        return out or None

    def deploy(self, path: str, content: Union[str, bytes], mode: Optional[str] = None) -> bool:
        """Write ``content`` to ``path`` only if it changed. Returns True if written.

        ``mode`` (e.g. ``"755"``) is applied after a write, and also when the
        content is unchanged so a lost mode is repaired.
        """
        data = content.encode("utf-8") if isinstance(content, str) else content
        want = hashlib.sha256(data).hexdigest()
        changed = self.sha256(path) != want
        if changed:
            self.ensure_dir(path.rsplit("/", 1)[0] or "/")
            self._ssh.write_bytes(path, data)
        if mode:
            self._ssh.exec(f"chmod {shlex.quote(mode)} {_q(path)}")
        return changed

    def ensure_dir(self, path: str, mode: Optional[str] = None) -> None:
        cmd = f"mkdir -p {_q(path)}"
        if mode:
            cmd += f" && chmod {shlex.quote(mode)} {_q(path)}"
        self._ssh.exec(cmd)

    def remove(self, *paths: str) -> None:
        """Remove files (missing ones are fine)."""
        if paths:
            self._ssh.exec("rm -f " + " ".join(_q(p) for p in paths))

    def remove_tree(self, path: str) -> None:
        """Recursively remove a directory we own. Refuses shallow paths."""
        if path.rstrip("/").count("/") < 2:
            raise ValueError(f"Refusing to remove shallow path: {path}")
        self._ssh.exec(f"rm -rf {_q(path)}")

    def exists(self, path: str) -> bool:
        return self._ssh.exec(f"[ -e {_q(path)} ] && echo y || true").strip() == "y"
