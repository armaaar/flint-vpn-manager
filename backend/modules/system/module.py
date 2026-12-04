"""System module — public API and wiring.

The app shell: first-time setup, unlock / lock / router change (it drives
every other module's ``on_unlock``/``on_lock`` through ``ModuleLifecycle``
supplied by the composition root), general settings, credentials, the
master password, and the log viewer. See ``CLAUDE.md``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable, Optional

from modules.system.adapters.inbound.http import create_blueprint
from modules.system.adapters.outbound.log_files import DirLogFiles
from modules.system.adapters.outbound.secret_store import (
    SecretsManagerStore, sops_master_password,
)
from modules.system.application.logs import LogsService
from modules.system.application.ports import ModuleLifecycle, RouterFactory, SecretStore
from modules.system.application.session import SessionService
from modules.system.application.settings import SettingsService
from shared.events import EventBus, SettingsChanged
from shared.events import bus as default_bus
from shared.module import UnlockContext

log = logging.getLogger("flintvpn")


class Modules:
    """``ModuleLifecycle`` over the other modules, in unlock order. One
    module failing never blocks the others or the unlock."""

    def __init__(self, modules: list):
        self._modules = modules

    def unlock(self, router, secrets: dict) -> None:
        ctx = UnlockContext(router=router, secrets=secrets)
        for m in self._modules:
            try:
                m.on_unlock(ctx)
            except Exception as e:
                log.warning(f"Module {getattr(m, 'name', m)} on_unlock failed: {e}", exc_info=True)

    def lock(self) -> None:
        for m in self._modules:
            try:
                m.on_lock()
            except Exception as e:
                log.warning(f"Module {getattr(m, 'name', m)} on_lock failed: {e}")


class SystemModule:
    name = "system"

    def __init__(self, modules: ModuleLifecycle, router_factory: RouterFactory,
                 log_dir: Path, proton_logged_in: Callable[[], bool] = lambda: False,
                 events: EventBus = default_bus, secrets: Optional[SecretStore] = None,
                 auto_unlock_secret: Callable[[], Optional[str]] = sops_master_password):
        secrets = secrets or SecretsManagerStore()
        self._session = SessionService(secrets, router_factory, modules, auto_unlock_secret)
        self._settings = SettingsService(
            secrets, lambda: self._session.restart_for_new_router(),
            lambda changes: events.publish(SettingsChanged(changes)),
        )
        self._logs = LogsService(DirLogFiles(log_dir))
        self._proton_logged_in = proton_logged_in

    # ── Public API ───────────────────────────────────────────────────────

    def session(self) -> SessionService:
        return self._session

    # ── Module protocol ──────────────────────────────────────────────────

    def blueprint(self):
        return create_blueprint(self._session, self._settings, self._logs,
                                self._proton_logged_in)

    def on_unlock(self, ctx: UnlockContext) -> None:
        """The system module drives unlock; nothing to do here."""

    def on_lock(self) -> None:
        """The system module drives lock; nothing to do here."""
