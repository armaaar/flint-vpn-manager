"""``SecretStore`` / ``AutoUnlockSecret`` over the shared persistence."""

from __future__ import annotations

from typing import Optional

import shared.persistence.secrets_manager as sm


class SecretsManagerStore:
    """Delegates to ``shared.persistence.secrets_manager`` (module state)."""

    def is_setup(self) -> bool:
        return sm.is_setup()

    def setup(self, **kw) -> None:
        sm.setup(**kw)

    def unlock(self, master_password: str) -> dict:
        return sm.unlock(master_password)

    def update(self, master_password: str, **updates) -> dict:
        return sm.update(master_password, **updates)

    def change_master_password(self, old_password: str, new_password: str) -> dict:
        return sm.change_master_password(old_password, new_password)

    def get_config(self) -> dict:
        return sm.get_config()

    def update_config(self, **updates) -> dict:
        return sm.update_config(**updates)


def sops_master_password() -> Optional[str]:
    """``flint.master_password`` from the SOPS file (raises SopsError)."""
    import shared.persistence.sops_store as sops
    return sops.get("flint", "master_password")
