"""Flask blueprint: ``/api/lan-access/*`` — networks, zone rules, isolation,
IPv6, device exceptions.

``service()`` returns the unlocked session's ``LanAccessService`` or None
(locked → 401).
"""

from __future__ import annotations

from functools import wraps
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("lan_access", __name__)

    def with_service(status=400):
        def deco(fn):
            @wraps(fn)
            def inner(*a, **kw):
                svc = service()
                if svc is None:
                    return jsonify(LOCKED[0]), LOCKED[1]
                try:
                    return jsonify(fn(svc, *a, **kw))
                except ValueError as e:
                    return jsonify({"error": str(e)}), status
            return inner
        return deco

    def body() -> dict:
        return request.get_json(silent=True) or {}

    @bp.route("/api/lan-access/networks", methods=["GET"])
    @with_service()
    def overview(svc):
        return svc.get_lan_overview()

    @bp.route("/api/lan-access/networks", methods=["POST"])
    @with_service()
    def create_network(svc):
        return svc.create_network(body())

    @bp.route("/api/lan-access/networks/<zone_id>", methods=["PUT"])
    @with_service()
    def update_network(svc, zone_id):
        return svc.update_network(zone_id, body())

    @bp.route("/api/lan-access/networks/<zone_id>", methods=["DELETE"])
    @with_service()
    def delete_network(svc, zone_id):
        return svc.delete_network(zone_id)

    @bp.route("/api/lan-access/networks/<zone_id>/devices", methods=["GET"])
    @with_service()
    def network_devices(svc, zone_id):
        return {"devices": svc.get_network_devices(zone_id)}

    @bp.route("/api/lan-access/rules", methods=["PUT"])
    @with_service()
    def update_rules(svc):
        return svc.update_access_rules(body().get("rules", []))

    @bp.route("/api/lan-access/isolation/<zone_id>", methods=["PUT"])
    @with_service(status=404)
    def set_isolation(svc, zone_id):
        return svc.set_isolation(zone_id, body().get("enabled", False))

    @bp.route("/api/lan-access/ipv6/<zone_id>", methods=["PUT"])
    @with_service(status=404)
    def set_ipv6(svc, zone_id):
        return svc.set_ipv6(zone_id, body().get("enabled", False))

    @bp.route("/api/lan-access/exceptions", methods=["GET"])
    @with_service()
    def list_exceptions(svc):
        return {"exceptions": svc.get_exceptions()}

    @bp.route("/api/lan-access/exceptions", methods=["POST"])
    @with_service()
    def add_exception(svc):
        return svc.add_exception(body())

    @bp.route("/api/lan-access/exceptions/<exc_id>", methods=["DELETE"])
    @with_service()
    def remove_exception(svc, exc_id):
        return svc.remove_exception(exc_id)

    return bp
