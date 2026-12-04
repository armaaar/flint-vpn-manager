"""Flask blueprint: ``/api/split-vpns/*`` — CRUD, connect/disconnect, logs,
client runtime.

``service()`` returns the unlocked session's ``SplitVpnService`` or None
(locked → 401). ValueError → 400, RuntimeError → 502.
"""

from __future__ import annotations

from typing import Callable, Optional

from flask import Blueprint, jsonify, request

LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("split_vpn", __name__)

    def run(method: str, *args):
        svc = service()
        if svc is None:
            return jsonify(LOCKED[0]), LOCKED[1]
        try:
            return jsonify(getattr(svc, method)(*args))
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except RuntimeError as e:
            return jsonify({"error": str(e)}), 502

    def body() -> dict:
        return request.get_json(silent=True) or {}

    @bp.route("/api/split-vpns", methods=["GET"])
    def list_vpns():
        return run("get_overview", request.args.get("live", "1") != "0")

    @bp.route("/api/split-vpns", methods=["POST"])
    def create():
        return run("create", body())

    @bp.route("/api/split-vpns/<vpn_id>", methods=["PUT"])
    def update(vpn_id):
        return run("update", vpn_id, body())

    @bp.route("/api/split-vpns/<vpn_id>", methods=["DELETE"])
    def delete(vpn_id):
        return run("delete", vpn_id)

    @bp.route("/api/split-vpns/<vpn_id>/connect", methods=["POST"])
    def connect(vpn_id):
        # otp is optional: without it the code is generated from the stored TOTP secret
        return run("connect", vpn_id, body().get("otp") or None)

    @bp.route("/api/split-vpns/<vpn_id>/disconnect", methods=["POST"])
    def disconnect(vpn_id):
        return run("disconnect", vpn_id)

    @bp.route("/api/split-vpns/<vpn_id>/log", methods=["GET"])
    def log(vpn_id):
        return run("get_log", vpn_id)

    @bp.route("/api/split-vpns/runtime", methods=["GET"])
    def runtime():
        return run("runtime_status")

    @bp.route("/api/split-vpns/runtime/install", methods=["POST"])
    def install_runtime():
        return run("install_runtime", body().get("type") or "barracuda")

    return bp
