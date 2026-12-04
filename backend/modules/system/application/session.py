"""Session lifecycle: setup, unlock (decrypt → connect → unlock every
module), lock, router change (lock → reconnect → re-unlock), SOPS
auto-unlock at startup."""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Optional

from modules.system.application.ports import (
    AutoUnlockSecret, ModuleLifecycle, RouterFactory, SecretStore,
)
from modules.system.domain import rules

log = logging.getLogger("flintvpn")

DEFAULT_SSH_KEY_PATH = "~/.ssh/id_ed25519"


def ssh_key_path(config: dict) -> str:
    """env FLINT_SSH_KEY → config.json ``ssh_key_path`` → default."""
    path = os.environ.get("FLINT_SSH_KEY") or config.get("ssh_key_path") or DEFAULT_SSH_KEY_PATH
    return os.path.expanduser(path)


class SessionService:
    def __init__(self, secrets: SecretStore, router_factory: RouterFactory,
                 modules: ModuleLifecycle, auto_unlock_secret: AutoUnlockSecret):
        self._secrets_store = secrets
        self._router_factory = router_factory
        self._modules = modules
        self._auto_secret = auto_unlock_secret
        self._lock = threading.RLock()   # unlock → start re-enters
        self._router = None
        self._secrets: Optional[dict] = None
        self.unlocked = False

    # ── State ────────────────────────────────────────────────────────────

    def is_setup(self) -> bool:
        return self._secrets_store.is_setup()

    def router(self) -> Any:
        """The router hub (lazily connected from config.json)."""
        with self._lock:
            if self._router is None:
                config = self._secrets_store.get_config()
                self._router = self._router_factory(
                    host=config.get("router_ip", rules.DEFAULT_ROUTER_IP),
                    key_filename=ssh_key_path(config),
                )
            return self._router

    # ── Setup / unlock / lock ────────────────────────────────────────────

    def setup(self, data: dict) -> None:
        missing = rules.missing_setup_fields(data)
        if missing:
            raise ValueError(f"Missing fields: {missing}")
        self._secrets_store.setup(
            proton_user=data["proton_user"], proton_pass=data["proton_pass"],
            router_pass=data["router_pass"], master_password=data["master_password"],
            router_ip=data.get("router_ip", rules.DEFAULT_ROUTER_IP),
        )

    def unlock(self, master_password: str) -> None:
        """Raises ValueError (wrong password) or FileNotFoundError (not set up)."""
        with self._lock:
            t = time.time()
            secrets = self._secrets_store.unlock(master_password)
            log.info(f"Unlock timing: decrypt={time.time()-t:.2f}s")
            self._start(secrets)

    def _start(self, secrets: dict) -> None:
        with self._lock:
            t = time.time()
            self._secrets = secrets
            self.unlocked = True
            self._modules.unlock(self.router(), secrets)
            log.info(f"Unlock timing: TOTAL={time.time()-t:.2f}s")

    def lock(self) -> None:
        """Stop every module and background job; forget the secrets."""
        with self._lock:
            self._modules.lock()
            self.unlocked = False
            self._secrets = None

    def restart_for_new_router(self) -> None:
        """Router IP changed: lock → drop the connection → re-unlock with the
        secrets in memory, so every module talks to the new router."""
        with self._lock:
            secrets = self._secrets
            self.lock()
            old, self._router = self._router, None
            if old is not None:
                try:
                    old.disconnect()
                except Exception:
                    pass
            if secrets is not None:
                self._start(secrets)

    def auto_unlock(self) -> bool:
        """Unlock at startup with the master password from SOPS
        (``flint.master_password``). True if it unlocked."""
        if not self._secrets_store.is_setup() or self.unlocked:
            return False
        try:
            master = self._auto_secret()
        except Exception as e:
            log.warning(f"SOPS auto-unlock skipped: {e}")
            return False
        if not master:
            return False
        try:
            self.unlock(master)
            log.info("Auto-unlocked from SOPS secrets")
            return True
        except (ValueError, FileNotFoundError) as e:
            log.warning(f"SOPS auto-unlock failed: {e}")
            return False
