"""Composition root (first slice) — builds and registers the modules.

Each bounded-context module under ``backend/modules/`` is constructed here
once at startup; its Flask blueprint is registered and the registry runs
its ``on_unlock``/``on_lock`` hooks. Grows into the full ``bootstrap.py``
(app factory + all wiring) during the Phase 3 migration.
"""

from __future__ import annotations

import logging
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

log = logging.getLogger("flintvpn")


def build_modules() -> list:
    """Construct every module. Order = unlock order."""
    from modules.activity.module import ActivityModule
    return [ActivityModule(DATA_DIR)]


def register_modules(app, registry) -> list:
    modules = build_modules()
    registry.modules = modules
    for m in modules:
        bp = m.blueprint()
        if bp is not None:
            app.register_blueprint(bp)
        log.info(f"Module registered: {m.name}")
    return modules
