"""Server preferences — blacklist / favourites (config.json), used by the
server picker, the optimizer and smart protocol."""

from typing import Callable, Optional

from flask import Blueprint, jsonify, request

import shared.persistence.secrets_manager as sm
from modules.vpn_routing.adapters.inbound.http_common import guards


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("server_preferences", __name__)
    require_unlocked, _, _ = guards(service)

    # ── Server Preferences (Blacklist / Favourites) ─────────────────────────────

    @bp.route("/api/settings/server-preferences")
    @require_unlocked
    def api_get_server_preferences():
        """Get server blacklist and favourites."""
        config = sm.get_config()
        return jsonify({
            "blacklist": config.get("server_blacklist", []),
            "favourites": config.get("server_favourites", []),
        })


    @bp.route("/api/settings/server-preferences", methods=["PUT"])
    @require_unlocked
    def api_update_server_preferences():
        """Replace server blacklist and/or favourites."""
        data = request.json or {}
        updates = {}
        if "blacklist" in data:
            updates["server_blacklist"] = list(data["blacklist"])
        if "favourites" in data:
            updates["server_favourites"] = list(data["favourites"])
        if not updates:
            return jsonify({"error": "Provide blacklist and/or favourites"}), 400
        sm.update_config(**updates)
        config = sm.get_config()
        return jsonify({
            "blacklist": config.get("server_blacklist", []),
            "favourites": config.get("server_favourites", []),
        })


    @bp.route("/api/settings/server-preferences/blacklist/<server_id>", methods=["POST"])
    @require_unlocked
    def api_add_to_blacklist(server_id):
        """Add a server to the blacklist."""
        config = sm.get_config()
        blacklist = config.get("server_blacklist", [])
        # Also remove from favourites if present
        favourites = config.get("server_favourites", [])
        if server_id not in blacklist:
            blacklist.append(server_id)
        favourites = [s for s in favourites if s != server_id]
        sm.update_config(server_blacklist=blacklist, server_favourites=favourites)
        return jsonify({"success": True})


    @bp.route("/api/settings/server-preferences/blacklist/<server_id>", methods=["DELETE"])
    @require_unlocked
    def api_remove_from_blacklist(server_id):
        """Remove a server from the blacklist."""
        config = sm.get_config()
        blacklist = [s for s in config.get("server_blacklist", []) if s != server_id]
        sm.update_config(server_blacklist=blacklist)
        return jsonify({"success": True})


    @bp.route("/api/settings/server-preferences/favourites/<server_id>", methods=["POST"])
    @require_unlocked
    def api_add_to_favourites(server_id):
        """Add a server to favourites."""
        config = sm.get_config()
        favourites = config.get("server_favourites", [])
        # Also remove from blacklist if present
        blacklist = config.get("server_blacklist", [])
        if server_id not in favourites:
            favourites.append(server_id)
        blacklist = [s for s in blacklist if s != server_id]
        sm.update_config(server_blacklist=blacklist, server_favourites=favourites)
        return jsonify({"success": True})


    @bp.route("/api/settings/server-preferences/favourites/<server_id>", methods=["DELETE"])
    @require_unlocked
    def api_remove_from_favourites(server_id):
        """Remove a server from favourites."""
        config = sm.get_config()
        favourites = [s for s in config.get("server_favourites", []) if s != server_id]
        sm.update_config(server_favourites=favourites)
        return jsonify({"success": True})

    return bp
