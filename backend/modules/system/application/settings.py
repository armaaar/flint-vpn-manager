"""General settings (config.json), credentials and the master password."""

from __future__ import annotations

import logging
from typing import Callable

from modules.system.application.ports import SecretStore
from modules.system.domain import rules

log = logging.getLogger("flintvpn")


class SettingsService:
    def __init__(self, secrets: SecretStore, restart_for_new_router: Callable[[], None],
                 publish_changes: Callable[[dict], None]):
        self._secrets = secrets
        self._restart = restart_for_new_router
        self._publish = publish_changes

    def get(self) -> dict:
        return self._secrets.get_config()

    def update(self, data: dict) -> dict:
        """Save, then apply: a new router IP restarts the session against
        it; other modules react to ``SettingsChanged`` (alternative routing,
        global IPv6)."""
        config = self._secrets.update_config(**data)
        if "router_ip" in data:
            self._restart()
        self._publish(dict(data))
        return config

    def update_credentials(self, data: dict) -> None:
        data = dict(data)
        master = data.pop("master_password", None)
        if not master:
            raise ValueError("master_password required")
        try:
            self._secrets.update(master, **data)
        except KeyError as e:
            raise ValueError(str(e))

    def change_master_password(self, old: str, new: str) -> None:
        rules.check_new_master_password(old, new)
        self._secrets.change_master_password(old, new)
        log.info("Master password changed")
