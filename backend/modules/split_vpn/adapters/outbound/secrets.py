"""Credential sources: ``secrets.enc`` (master-password vault) and the
SOPS file (shared persistence)."""

from __future__ import annotations

import shared.persistence.secrets_manager as sm
import shared.persistence.sops_store as sops


class SecretsVault:
    """``CredentialVault`` over ``secrets.enc``."""

    def unlock(self, master_password: str) -> dict:
        return sm.unlock(master_password)

    def update(self, master_password: str, **fields) -> None:
        sm.update(master_password, **fields)


def sops_credentials(ref: str) -> dict:
    """``SopsCredentials``: a split VPN's credentials by SOPS reference."""
    try:
        return sops.split_vpn_credentials(ref)
    except sops.SopsError as e:
        raise ValueError(str(e)) from e
