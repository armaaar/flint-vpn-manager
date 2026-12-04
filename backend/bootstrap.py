"""Composition root + Flask app factory.

Everything is wired here, once: logging, every bounded-context module
(``backend/modules/*``: blueprint + unlock/lock hooks, peers wired to each
other's public API), the static frontend and the SOPS auto-unlock.
``app.py`` is just the entry point.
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

class AppModules:
    """Every module of the app; ``system`` drives the others' lifecycle."""

    def __init__(self, modules: list, system):
        self.modules = modules          # unlock order
        self.system = system

    def all(self) -> list:
        return [self.system, *self.modules]

    def module(self, name: str):
        return next((m for m in self.all() if m.name == name), None)


def build_modules(log_dir: Path = LOG_DIR, data_dir: Path = DATA_DIR) -> AppModules:
    """Construct and wire every bounded-context module.

    Peers reach each other's public API lazily (``lambda: x.service()``):
    a peer may unlock later, and is None while locked. Devices unlocks
    first (VPN routing's tracker reads its leases), then VPN routing — it
    restores the profile store from the router's backup before the rest.
    """
    from modules.activity.module import ActivityModule
    from modules.devices.module import DevicesModule
    from modules.dns_filtering.module import DnsFilteringModule
    from modules.lan_access.module import LanAccessModule
    from modules.split_vpn.module import SplitVpnModule
    from modules.system.module import Modules, SystemModule
    from modules.vpn_bypass.module import VpnBypassModule
    from modules.vpn_routing.module import VpnRoutingModule, build_router

    vpn = VpnRoutingModule(devices_service=lambda: devices.service(),
                           lan_service=lambda: lan.service())
    devices = DevicesModule(lan_service=lambda: lan.service(),
                            assignments=vpn.device_assignments)
    lan = LanAccessModule(devices_service=lambda: devices.service())
    modules = [
        devices, vpn, lan, DnsFilteringModule(vpn_routing=vpn),
        VpnBypassModule(vpn_routing=vpn), SplitVpnModule(vpn_routing=vpn),
        ActivityModule(data_dir, devices_service=lambda: devices.service(),
                       lan_service=lambda: lan.service(), groups=vpn.groups),
    ]
    system = SystemModule(Modules(modules), build_router, log_dir,
                          proton_logged_in=lambda: vpn.proton().is_logged_in)
    return AppModules(modules, system)


# ── App factory ──────────────────────────────────────────────────────────────

def create_app() -> Flask:
    configure_logging()
    app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="")
    mods = build_modules()
    for m in mods.all():
        app.register_blueprint(m.blueprint())
        log.info(f"Module registered: {m.name}")
    app.extensions["fvpn"] = mods

    @app.route("/")
    def index():
        """Serve the dashboard."""
        return send_from_directory(str(STATIC_DIR), "index.html")

    return app


def start_sops_auto_unlock(app: Flask) -> None:
    """Unlock in the background from the SOPS secrets file (if it holds a
    master password) — so a restart doesn't leave the app locked."""
    session = app.extensions["fvpn"].system.session()

    def run():
        try:
            session.auto_unlock()
        except Exception as e:  # never take the server down
            log.warning(f"SOPS auto-unlock error: {e}")

    threading.Thread(target=run, name="sops-auto-unlock", daemon=True).start()
