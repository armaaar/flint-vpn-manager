"""Other modules' public APIs, adapted to this module's ports."""

from __future__ import annotations

from typing import Callable, Optional


class LanNetworks:
    """``NetworkSource`` over the lan_access module's service (looked up
    lazily: it may unlock after this module, and is None while locked)."""

    def __init__(self, lan_service: Callable[[], Optional[object]]):
        self._lan_service = lan_service

    def __call__(self) -> list[dict]:
        svc = self._lan_service()
        return svc.get_networks() if svc is not None else []
