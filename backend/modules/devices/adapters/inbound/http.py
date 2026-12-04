"""Flask blueprint: ``/api/devices`` — list, label, reserved IP.

The group-assignment endpoint (``PUT /api/devices/<mac>/profile``) belongs to
VPN routing (``modules/vpn_routing/adapters/inbound/http_assignments.py``).
``service()`` returns the unlocked session's ``DevicesService`` or None
(locked → 401).
"""

from __future__ import annotations

import logging
from functools import wraps
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

log = logging.getLogger("flintvpn")

LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("devices", __name__)

    def with_service(fn):
        @wraps(fn)
        def inner(*a, **kw):
            svc = service()
            if svc is None:
                return jsonify(LOCKED[0]), LOCKED[1]
            try:
                return jsonify(fn(svc, *a, **kw))
            except ValueError as e:
                return jsonify({"error": str(e)}), 400
            except Exception as e:
                log.error(f"{fn.__name__} failed: {e}")
                return jsonify({"error": str(e)}), 500
        return inner

    @bp.route("/api/devices", methods=["GET"])
    @with_service
    def list_devices(svc):
        return svc.list_devices()

    @bp.route("/api/devices/<mac>/label", methods=["PUT"])
    @with_service
    def set_label(svc, mac):
        """Body: {label: "Living Room TV", device_class?: "computer"}"""
        data = request.json or {}
        label = (data.get("label") or "").strip()
        device_class = data.get("device_class") or ""
        svc.set_label(mac, label, device_class)
        return {"success": True, "label": label, "device_class": device_class}

    @bp.route("/api/devices/<mac>/reserved-ip", methods=["PUT"])
    @with_service
    def reserve_ip(svc, mac):
        """Body: {ip: "192.168.8.100"}"""
        ip = ((request.json or {}).get("ip") or "").strip()
        if not ip:
            raise ValueError("IP address is required")
        svc.reserve_ip(mac, ip)
        return {"success": True, "mac": mac, "ip": ip}

    @bp.route("/api/devices/<mac>/reserved-ip", methods=["DELETE"])
    @with_service
    def release_ip(svc, mac):
        svc.release_ip(mac)
        return {"success": True, "mac": mac}

    return bp
