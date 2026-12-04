"""BypassStore over the ``vpn_bypass`` section of config.json."""

from __future__ import annotations

from typing import Callable

from shared.persistence.config_store import ConfigSection

SECTION = "vpn_bypass"


class ConfigBypassStore(ConfigSection):
    def __init__(self, store_factory: Callable):
        super().__init__(store_factory, SECTION)
