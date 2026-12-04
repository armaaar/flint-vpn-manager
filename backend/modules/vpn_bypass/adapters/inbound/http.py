"""Flask blueprint: ``/api/vpn-bypass/*`` — exception CRUD, presets, dnsmasq-full.

``service()`` returns the unlocked session's ``VpnBypassService`` or None
(locked → 401).
"""

from __future__ import annotations

from functools import wraps
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("vpn_bypass", __name__)

    def with_service(errors=(ValueError,), status=400):
        def deco(fn):
            @wraps(fn)
            def inner(*a, **kw):
                svc = service()
                if svc is None:
                    return jsonify(LOCKED[0]), LOCKED[1]
                try:
                    return jsonify(fn(svc, *a, **kw))
                except errors as e:
                    return jsonify({"error": str(e)}), status
            return inner
        return deco

    @bp.route("/api/vpn-bypass", methods=["GET"])
    @with_service()
    def overview(svc):
        return svc.get_overview()

    @bp.route("/api/vpn-bypass/exceptions", methods=["POST"])
    @with_service()
    def add_exception(svc):
        return svc.add_exception(request.json)

    @bp.route("/api/vpn-bypass/exceptions/<exc_id>", methods=["PUT"])
    @with_service()
    def update_exception(svc, exc_id):
        return svc.update_exception(exc_id, request.json)

    @bp.route("/api/vpn-bypass/exceptions/<exc_id>", methods=["DELETE"])
    @with_service()
    def delete_exception(svc, exc_id):
        return svc.remove_exception(exc_id)

    @bp.route("/api/vpn-bypass/exceptions/<exc_id>/toggle", methods=["PUT"])
    @with_service()
    def toggle_exception(svc, exc_id):
        return svc.toggle_exception(exc_id, (request.json or {}).get("enabled", True))

    @bp.route("/api/vpn-bypass/presets", methods=["POST"])
    @with_service()
    def save_preset(svc):
        return svc.save_custom_preset(request.json)

    @bp.route("/api/vpn-bypass/presets/<preset_id>", methods=["PUT"])
    @with_service()
    def update_preset(svc, preset_id):
        return svc.save_custom_preset({**(request.json or {}), "id": preset_id})

    @bp.route("/api/vpn-bypass/presets/<preset_id>", methods=["DELETE"])
    @with_service()
    def delete_preset(svc, preset_id):
        return svc.delete_custom_preset(preset_id)

    @bp.route("/api/vpn-bypass/dnsmasq-install", methods=["POST"])
    @with_service(errors=(Exception,), status=500)
    def install_dnsmasq_full(svc):
        return svc.install_dnsmasq_full()

    return bp
