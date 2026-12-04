"""Composition root + Flask app factory.

Everything is wired here, once: logging, the legacy blueprints, every
bounded-context module (``backend/modules/*``: blueprint + unlock/lock hooks),
the static frontend and the SOPS auto-unlock. ``app.py`` is just the entry
point. As legacy areas migrate into modules (Phase 3 of the plan), their
blueprints move from ``LEGACY_BLUEPRINTS`` into ``build_modules()``.
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path

from flask import Flask, send_from_directory

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / "static"
LOG_DIR = PROJECT_ROOT / "logs"
DATA_DIR = Path(__file__).resolve().parent / "data"

log = logging.getLogger("flintvpn")


# ── Logging ──────────────────────────────────────────────────────────────────

def configure_logging() -> None:
    """app.log (actions), error.log (errors), console, access.log (werkzeug)."""
    if getattr(log, "_fvpn_configured", False):
        return
    LOG_DIR.mkdir(exist_ok=True)
    log.setLevel(logging.DEBUG)

    app_handler = logging.FileHandler(LOG_DIR / "app.log")
    app_handler.setLevel(logging.INFO)
    app_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))

    error_handler = logging.FileHandler(LOG_DIR / "error.log")
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s\n%(exc_info)s"))

    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))

    for h in (app_handler, error_handler, console):
        log.addHandler(h)

    access = logging.FileHandler(LOG_DIR / "access.log")
    access.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    logging.getLogger("werkzeug").addHandler(access)
    log._fvpn_configured = True


# ── Modules ──────────────────────────────────────────────────────────────────

def build_modules() -> list:
    """Construct every bounded-context module. Order = unlock order."""
    from modules.activity.module import ActivityModule
    from modules.devices.module import DevicesModule
    from modules.dns_filtering.module import DnsFilteringModule
    from modules.lan_access.module import LanAccessModule
    from modules.split_vpn.module import SplitVpnModule
    from modules.vpn_bypass.module import VpnBypassModule
    # Peers reach each other's public API lazily (a peer may unlock later).
    devices = DevicesModule(lan_service=lambda: lan.service())
    lan = LanAccessModule(devices_service=lambda: devices.service())
    return [devices, lan, DnsFilteringModule(), VpnBypassModule(),
            SplitVpnModule(),
            ActivityModule(DATA_DIR, devices_service=lambda: devices.service(),
                           lan_service=lambda: lan.service())]


def legacy_blueprints() -> list:
    """Blueprints of areas not yet migrated into modules."""
    from routes.auth import auth_bp
    from routes.devices import devices_bp
    from routes.logs import logs_bp
    from routes.profiles import profiles_bp
    from routes.settings import settings_bp
    from routes.stream import stream_bp
    return [auth_bp, profiles_bp, devices_bp, settings_bp, stream_bp,
            logs_bp]


def register_modules(app: Flask, registry) -> list:
    modules = build_modules()
    registry.modules = modules
    for m in modules:
        bp = m.blueprint()
        if bp is not None:
            app.register_blueprint(bp)
        log.info(f"Module registered: {m.name}")
    return modules


# ── App factory ──────────────────────────────────────────────────────────────

def create_app() -> Flask:
    configure_logging()
    app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="")
    for bp in legacy_blueprints():
        app.register_blueprint(bp)

    from service_registry import registry
    register_modules(app, registry)

    @app.route("/")
    def index():
        """Serve the dashboard."""
        return send_from_directory(str(STATIC_DIR), "index.html")

    return app


def start_sops_auto_unlock() -> None:
    """Unlock in the background from the SOPS secrets file (if it holds a
    master password) — so a restart doesn't leave the app locked."""
    from routes.auth import auto_unlock_from_sops

    def run():
        try:
            auto_unlock_from_sops()
        except Exception as e:  # never take the server down
            log.warning(f"SOPS auto-unlock error: {e}")

    threading.Thread(target=run, name="sops-auto-unlock", daemon=True).start()
