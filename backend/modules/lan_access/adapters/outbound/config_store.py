"""LanStore over the ``lan_access`` section of config.json."""

from __future__ import annotations

from typing import Callable

from shared.persistence.config_store import ConfigSection

SECTION = "lan_access"


class ConfigLanStore(ConfigSection):
    def __init__(self, store_factory: Callable):
        super().__init__(store_factory, SECTION)
