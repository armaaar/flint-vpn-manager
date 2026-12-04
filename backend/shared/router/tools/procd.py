"""Procd tool — install / remove our own procd-managed services.

A service is an ``/etc/init.d/<name>`` script (``USE_PROCD=1``). Install is
hash-checked: an unchanged script is not rewritten and the service is only
(re)started when the script changed or it isn't running.

Only for services *we* own (``fvpn-*``); system services go through
``ServiceCtl``.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from shared.router.tools.files import Files
from shared.router.tools.service_ctl import ServiceCtl

if TYPE_CHECKING:
    from shared.router.tools import SshExecutor

_NAME_RE = re.compile(r"^fvpn-[a-z0-9-]+$")


class Procd:
    """Lifecycle of fvpn-* procd services."""

    def __init__(self, ssh: SshExecutor):
        self._ssh = ssh
        self._files = Files(ssh)
        self._svc = ServiceCtl(ssh)

    @staticmethod
    def _check(name: str) -> str:
        if not _NAME_RE.match(name):
            raise ValueError(f"Not an fvpn-* service name: {name!r}")
        return name

    def running_instances(self, name: str) -> list[str]:
        """Names of the service's procd instances that are currently running."""
        self._check(name)
        raw = self._ssh.exec(
            f"ubus call service list '{{\"name\":\"{name}\"}}' 2>/dev/null || true"
        )
        try:
            data = json.loads(raw) if raw.strip() else {}
        except ValueError:
            return []
        instances = (data.get(name) or {}).get("instances") or {}
        return [k for k, v in instances.items() if v.get("running")]

    def install(self, name: str, script: str) -> bool:
        """Deploy the init script, enable it and make sure it runs.

        Returns True if the script changed (and the service was restarted).
        """
        self._check(name)
        changed = self._files.deploy(f"/etc/init.d/{name}", script, mode="755")
        self._svc.enable(name)
        if changed:
            self._svc.restart(name)
        elif not self.running_instances(name):
            self._svc.start(name)
        return changed

    def remove(self, name: str) -> None:
        """Stop, disable and delete the service."""
        self._check(name)
        self._svc.stop(name)
        self._svc.disable(name)
        self._files.remove(f"/etc/init.d/{name}")
