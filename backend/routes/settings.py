"""Settings blueprint — App settings, server preferences, credentials."""


from flask import Blueprint, request, jsonify

import shared.persistence.secrets_manager as sm
from service_registry import registry as _registry
from routes._helpers import require_unlocked, get_service, get_proton, get_router, log

settings_bp = Blueprint("settings", __name__)


# ── General Settings ─────────────────────────────────────────────────────────

@settings_bp.route("/api/settings")
@require_unlocked
def api_get_settings():
    """Get non-sensitive config."""
    return jsonify(sm.get_config())


@settings_bp.route("/api/settings", methods=["PUT"])
@require_unlocked
def api_update_settings():
    """Update non-sensitive config (router_ip etc)."""
    data = request.json
    config = sm.update_config(**data)

    # Apply alternative routing change at runtime
    if "alternative_routing" in data:
        try:
            get_proton().set_alternative_routing(data["alternative_routing"] is not False)
        except Exception as e:
            log.warning(f"Failed to apply alternative routing setting: {e}")

    # Router IP changed: restart the whole session against the new router
    # (lock → reconfigure → re-unlock with the in-memory secrets).
    if "router_ip" in data:
        from routes.auth import restart_session_for_new_router
        restart_session_for_new_router()

    # Apply global IPv6 setting — cascades to all networks
    if "global_ipv6_enabled" in data:
        try:
            router = get_router()
            lan = _registry.module("lan_access")
            lan_svc = lan.service() if lan else None
            if data["global_ipv6_enabled"]:
                router.firewall.ensure_ipv6_router_enabled()
                if lan_svc:  # every network gets IPv6
                    lan_svc.set_ipv6_all(True)
            else:
                if lan_svc:  # networks first, then the router
                    lan_svc.set_ipv6_all(False)
                router.firewall.disable_ipv6_router()
        except Exception as e:
            log.warning(f"Failed to apply global IPv6 setting: {e}")

    return jsonify(config)


# ── Server Preferences (Blacklist / Favourites) ─────────────────────────────

@settings_bp.route("/api/settings/server-preferences")
@require_unlocked
def api_get_server_preferences():
    """Get server blacklist and favourites."""
    config = sm.get_config()
    return jsonify({
        "blacklist": config.get("server_blacklist", []),
        "favourites": config.get("server_favourites", []),
    })


@settings_bp.route("/api/settings/server-preferences", methods=["PUT"])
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


@settings_bp.route("/api/settings/server-preferences/blacklist/<server_id>", methods=["POST"])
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


@settings_bp.route("/api/settings/server-preferences/blacklist/<server_id>", methods=["DELETE"])
@require_unlocked
def api_remove_from_blacklist(server_id):
    """Remove a server from the blacklist."""
    config = sm.get_config()
    blacklist = [s for s in config.get("server_blacklist", []) if s != server_id]
    sm.update_config(server_blacklist=blacklist)
    return jsonify({"success": True})


@settings_bp.route("/api/settings/server-preferences/favourites/<server_id>", methods=["POST"])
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


@settings_bp.route("/api/settings/server-preferences/favourites/<server_id>", methods=["DELETE"])
@require_unlocked
def api_remove_from_favourites(server_id):
    """Remove a server from favourites."""
    config = sm.get_config()
    favourites = [s for s in config.get("server_favourites", []) if s != server_id]
    sm.update_config(server_favourites=favourites)
    return jsonify({"success": True})


# ── Credentials ──────────────────────────────────────────────────────────────

@settings_bp.route("/api/settings/credentials", methods=["PUT"])
@require_unlocked
def api_update_credentials():
    """Update encrypted credentials."""
    data = request.json
    master_password = data.pop("master_password", None)
    if not master_password:
        return jsonify({"error": "master_password required"}), 400

    try:
        sm.update(master_password, **data)
        return jsonify({"success": True})
    except (ValueError, KeyError) as e:
        return jsonify({"error": str(e)}), 400


@settings_bp.route("/api/settings/master-password", methods=["PUT"])
@require_unlocked
def api_change_master_password():
    """Change the master password.

    Body: {old_password, new_password}
    """
    data = request.json
    old_password = data.get("old_password")
    new_password = data.get("new_password")

    if not old_password or not new_password:
        return jsonify({"error": "Both old_password and new_password required"}), 400

    if len(new_password) < 4:
        return jsonify({"error": "New password too short (minimum 4 characters)"}), 400

    try:
        sm.change_master_password(old_password, new_password)
        log.info("Master password changed")
        return jsonify({"success": True})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
