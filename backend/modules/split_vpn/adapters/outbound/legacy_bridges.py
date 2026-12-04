"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``shared.persistence.secrets_manager.config_store`` (config.json)
- ``SecretsVault`` → ``shared.persistence.secrets_manager`` unlock/update (secrets.enc)
- ``sops_credentials`` → ``shared.persistence.sops_store.split_vpn_credentials``
- ``LegacyGroupDirectory`` → profile store + ``modules.vpn_routing.module`` lookups
  (vpn_routing / devices public APIs when they migrate)
"""

from __future__ import annotations


def config_store():
    import shared.persistence.secrets_manager as sm
    return sm.config_store()


class SecretsVault:
    def unlock(self, master_password: str) -> dict:
        import shared.persistence.secrets_manager as sm
        return sm.unlock(master_password)

    def update(self, master_password: str, **fields) -> None:
        import shared.persistence.secrets_manager as sm
        sm.update(master_password, **fields)


def sops_credentials(ref: str) -> dict:
    import shared.persistence.sops_store as sops
    try:
        return sops.split_vpn_credentials(ref)
    except sops.SopsError as e:
        raise ValueError(str(e)) from e


class LegacyGroupDirectory:
    def __init__(self, router):
        self._router = router

    def groups(self) -> dict[str, dict]:
        import shared.persistence.profile_store as ps
        return {p["id"]: p for p in ps.load().get("profiles", [])}

    def ipsets(self) -> dict[str, str]:
        from modules.vpn_routing.module import build_group_ipset_map
        return build_group_ipset_map(self._router)

    def members(self) -> dict[str, str]:
        from modules.vpn_routing.module import resolve_group_members
        return resolve_group_members(self._router)

    def dnsmasq_ifaces(self) -> dict[str, str]:
        from modules.vpn_routing.module import build_dnsmasq_iface_map
        return build_dnsmasq_iface_map(self._router)
