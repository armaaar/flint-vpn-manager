"""Proton login blueprint — password (+ CAPTCHA) and 2FA steps.

Never log request bodies here: they hold the Proton password and 2FA code.
"""

from __future__ import annotations

import logging
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

from modules.vpn_routing.adapters.inbound.http_common import guards
from modules.vpn_routing.application.proton_login import (
    BadCredentialsError, ProtonUnavailableError, TwoFactorError,
)

log = logging.getLogger("flintvpn")


def _field(data, name: str) -> str:
    value = data.get(name) if isinstance(data, dict) else None
    return value if isinstance(value, str) else ""


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("proton_login", __name__)
    require_unlocked, get_service, _ = guards(service)

    @bp.route("/api/proton/login", methods=["POST"])
    @require_unlocked
    def api_proton_login():
        """Body: {username, password, captcha_token?}"""
        data = request.get_json(silent=True)
        username, password = _field(data, "username").strip(), _field(data, "password")
        if not username or not password:
            return jsonify({"error": "username and password required"}), 400
        try:
            step = get_service().proton.sign_in(
                username, password, _field(data, "captcha_token") or None)
        except BadCredentialsError as e:
            return jsonify({"error": str(e)}), 401
        except ProtonUnavailableError as e:
            return jsonify({"error": str(e)}), 502
        log.info(f"Proton login: {step.status}")
        return jsonify(step.as_dict())

    @bp.route("/api/proton/2fa", methods=["POST"])
    @require_unlocked
    def api_proton_2fa():
        """Body: {code}"""
        code = "".join(_field(request.get_json(silent=True), "code").split())
        if not code:
            return jsonify({"error": "code required"}), 400
        try:
            step = get_service().proton.sign_in_2fa(code)
        except TwoFactorError as e:
            return jsonify({"error": str(e), "restart": e.restart}), 401
        except ProtonUnavailableError as e:
            return jsonify({"error": str(e)}), 502
        log.info(f"Proton login: {step.status}")
        return jsonify(step.as_dict())

    return bp
