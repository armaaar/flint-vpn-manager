"""BypassStore over the ``vpn_bypass`` section of config.json."""

from __future__ import annotations

from typing import Callable

SECTION = "vpn_bypass"


class ConfigBypassStore:
    """``store_factory()`` returns the app's ``ConfigStore`` (resolved per call
    so a test can repoint the config file)."""

    def __init__(self, store_factory: Callable):
        self._store = store_factory

    def read(self) -> dict:
        return self._store().get().get(SECTION, {})

    def mutate(self, fn: Callable[[dict], object]) -> dict:
        out = {}

        def edit(cfg):
            section = cfg.setdefault(SECTION, {})
            fn(section)
            out["s"] = section

        self._store().mutate(edit)
        return out["s"]
