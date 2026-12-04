"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``persistence.secrets_manager.config_store`` (config.json)
- ``mdns`` → the router hub's ``firewall`` facade (mDNS reflection)
"""

from __future__ import annotations


def config_store():
    import persistence.secrets_manager as sm
    return sm.config_store()


def mdns(router):
    return router.firewall
