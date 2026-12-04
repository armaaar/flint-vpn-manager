"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``shared.persistence.secrets_manager.config_store`` (config.json)
- ``group_ipsets`` → ``services.group_ipsets`` (group → MAC ipset; moves to the
  vpn_routing module's public API when it migrates)
"""

from __future__ import annotations


def config_store():
    import shared.persistence.secrets_manager as sm
    return sm.config_store()


def group_ipsets(router):
    def lookup() -> dict[str, str]:
        from services.group_ipsets import build_group_ipset_map
        return build_group_ipset_map(router)
    return lookup
