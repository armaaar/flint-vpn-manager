"""Flask blueprint: status / setup / unlock / lock, settings, credentials,
master password, logs."""

from __future__ import annotations

import functools
import logging
from typing import Callable

from flask import Blueprint, jsonify, request

from modules.system.application.logs import LogNotFound

log = logging.getLogger("flintvpn")

LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(session, settings, logs, proton_logged_in: Callable[[], bool]) -> Blueprint:
    bp = Blueprint("system", __name__)

    def require_unlocked(f):
        @functools.wraps(f)
        def wrapper(*a, **kw):
            if not session.unlocked:
                return jsonify(LOCKED[0]), LOCKED[1]
            return f(*a, **kw)
        return wrapper

    # ── Session ──────────────────────────────────────────────────────────

    @bp.route("/api/status")
    def status():
        """setup-needed | locked | unlocked (+ ProtonVPN login state)."""
        if not session.is_setup():
            return jsonify({"status": "setup-needed"})
        if not session.unlocked:
            return jsonify({"status": "locked"})
        return jsonify({"status": "unlocked", "proton_logged_in": proton_logged_in()})

    @bp.route("/api/setup", methods=["POST"])
    def setup():
        """First-time setup: store encrypted credentials."""
        try:
            session.setup(request.json or {})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        return jsonify({"success": True})

    @bp.route("/api/unlock", methods=["POST"])
    def unlock():
        data = request.json or {}
        if "master_password" not in data:
            return jsonify({"error": "master_password required"}), 400
        try:
            session.unlock(data["master_password"])
            return jsonify({"success": True})
        except (ValueError, FileNotFoundError) as e:
            return jsonify({"error": str(e)}), 401

    @bp.route("/api/lock", methods=["POST"])
    def lock():
        """Lock without restarting: stops every module and background job."""
        session.lock()
        log.info("Session locked")
        return jsonify({"success": True})

    # ── Settings ─────────────────────────────────────────────────────────

    @bp.route("/api/settings")
    @require_unlocked
    def get_settings():
        """Non-sensitive config."""
        return jsonify(settings.get())

    @bp.route("/api/settings", methods=["PUT"])
    @require_unlocked
    def update_settings():
        return jsonify(settings.update(request.json or {}))

    @bp.route("/api/settings/credentials", methods=["PUT"])
    @require_unlocked
    def update_credentials():
        try:
            settings.update_credentials(request.json or {})
            return jsonify({"success": True})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    @bp.route("/api/settings/master-password", methods=["PUT"])
    @require_unlocked
    def change_master_password():
        """Body: {old_password, new_password}"""
        data = request.json or {}
        try:
            settings.change_master_password(data.get("old_password"), data.get("new_password"))
            return jsonify({"success": True})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    # ── Logs ─────────────────────────────────────────────────────────────

    @bp.route("/api/logs")
    @require_unlocked
    def list_logs():
        return jsonify(logs.list())

    @bp.route("/api/logs/<name>")
    @require_unlocked
    def read_log(name):
        """Last ``lines`` (default 200) lines of a log file."""
        try:
            return jsonify(logs.tail(name, int(request.args.get("lines", 200))))
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except LogNotFound:
            return jsonify({"error": "Log not found"}), 404
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route("/api/logs/<name>", methods=["DELETE"])
    @require_unlocked
    def clear_log(name):
        try:
            logs.clear(name)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        return jsonify({"success": True})

    return bp
