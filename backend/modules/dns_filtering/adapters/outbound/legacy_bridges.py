"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``shared.persistence.secrets_manager.config_store`` (config.json)
- ``filter_targets`` → the dnsmasq instances of groups with ``adblock`` on
  (``modules.vpn_routing.module.build_dnsmasq_iface_map``; the vpn_routing
  module's public API when it migrates).
"""

from __future__ import annotations


def config_store():
    import shared.persistence.secrets_manager as sm
    return sm.config_store()


def filter_targets(router):
    def targets() -> set[str]:
        import shared.persistence.profile_store as ps
        from modules.vpn_routing.module import build_dnsmasq_iface_map
        wanted = {p["id"] for p in ps.load().get("profiles", []) if p.get("adblock")}
        if not wanted:
            return set()
        return {iface for gid, iface in build_dnsmasq_iface_map(router).items() if gid in wanted}
    return targets
