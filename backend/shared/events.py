"""In-process event bus — how modules react to each other's changes.

A module publishes a fact ("group X was deleted"); every other module that
cares subscribed a handler at startup. Replaces the hand-made notifications
in routes ("after deleting a group, also tell bypass, split VPN, …").

Handlers run synchronously in the publisher's thread, in subscription
order. A failing handler is logged and never stops the others or the
publisher — the publishing use case already succeeded.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Optional, TypeVar

log = logging.getLogger("flintvpn")

E = TypeVar("E")


# ── Events ───────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class GroupDeleted:
    group_id: str


@dataclass(frozen=True)
class GroupChanged:
    """A group's type, tunnel, routing or DNS options changed (not cosmetic
    edits). ``group_id`` None = one or more groups, not specified."""
    group_id: Optional[str] = None


@dataclass(frozen=True)
class AssignmentChanged:
    """A device moved between groups (``group_id`` None = unassigned)."""
    mac: str
    group_id: Optional[str]


@dataclass(frozen=True)
class DevicesChanged:
    """The device list or a device's label/network changed."""


@dataclass(frozen=True)
class NetworksChanged:
    """A LAN network was created, deleted or re-addressed."""


@dataclass(frozen=True)
class SettingsChanged:
    """General settings were saved; ``changes`` holds the updated keys."""
    changes: dict = field(default_factory=dict)


# ── Bus ──────────────────────────────────────────────────────────────────────

class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[type, list[Callable]] = defaultdict(list)
        self._lock = threading.Lock()

    def subscribe(self, event_type: type[E], handler: Callable[[E], None]) -> None:
        with self._lock:
            self._handlers[event_type].append(handler)

    def publish(self, event) -> None:
        with self._lock:
            handlers = list(self._handlers.get(type(event), ()))
        for h in handlers:
            try:
                h(event)
            except Exception as e:
                log.warning(f"Event handler {getattr(h, '__qualname__', h)} for "
                            f"{type(event).__name__} failed: {e}", exc_info=True)

    def clear(self) -> None:
        """Test helper."""
        with self._lock:
            self._handlers.clear()


bus = EventBus()
