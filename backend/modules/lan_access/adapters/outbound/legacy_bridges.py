"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``persistence.secrets_manager.config_store`` (config.json)
- ``devices`` → the router hub's ``devices`` facade (DHCP leases, ARP,
  gl-clients); becomes the devices module's public API when it migrates
- ``mdns`` → the router hub's ``firewall`` facade (mDNS reflection)
"""

from __future__ import annotations


def config_store():
    import persistence.secrets_manager as sm
    return sm.config_store()


def devices(router):
    return router.devices


def mdns(router):
    return router.firewall
