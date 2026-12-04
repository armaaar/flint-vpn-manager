"""Module protocol — how a bounded-context module plugs into the app.

A module is built once at startup (so its Flask blueprint can be
registered), started on unlock and stopped on lock:

    class ActivityModule:
        name = "activity"
        def blueprint(self): ...           # Flask Blueprint or None
        def on_unlock(self, ctx): ...      # start jobs, reconcile router state
        def on_lock(self): ...             # stop jobs, drop session state

``on_unlock`` must not raise for recoverable problems — log and continue,
one module failing must not block the others or the unlock.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Protocol, runtime_checkable


@dataclass(frozen=True)
class UnlockContext:
    """What a module receives when the session unlocks.

    ``router`` is the live SSH transport + tool hub (``RouterSsh`` subclass).
    ``bridges`` carries temporary adapters into not-yet-migrated legacy code
    (e.g. ``{"legacy_registry": registry}``); each one disappears when the
    code it bridges to becomes a module with a public API.
    """

    router: Any
    secrets: dict = field(default_factory=dict)
    bridges: dict = field(default_factory=dict)


@runtime_checkable
class Module(Protocol):
    name: str

    def blueprint(self) -> Optional[Any]: ...

    def on_unlock(self, ctx: UnlockContext) -> None: ...

    def on_lock(self) -> None: ...
