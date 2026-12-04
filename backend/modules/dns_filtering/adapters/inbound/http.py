"""Flask blueprint: ``/api/settings/adblock*`` — blocklist settings, update
now, blocked-domain search.

``service()`` returns the unlocked session's ``DnsFilteringService`` or None
(locked → 401).
"""

from __future__ import annotations

import logging
from functools import wraps
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

from modules.dns_filtering.application.service import DownloadFailedError, NoSourcesError

log = logging.getLogger("flintvpn")
LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("dns_filtering", __name__)

    def with_service(fn):
        @wraps(fn)
        def inner(*a, **kw):
            svc = service()
            if svc is None:
                return jsonify(LOCKED[0]), LOCKED[1]
            return fn(svc, *a, **kw)
        return inner

    @bp.route("/api/settings/adblock", methods=["GET"])
    @with_service
    def get_settings(svc):
        return jsonify(svc.get_settings())

    @bp.route("/api/settings/adblock", methods=["PUT"])
    @with_service
    def update_settings(svc):
        return jsonify(svc.update_settings(request.get_json(silent=True) or {}))

    @bp.route("/api/settings/adblock/update-now", methods=["POST"])
    @with_service
    def update_now(svc):
        try:
            return jsonify(svc.update_now())
        except NoSourcesError as e:
            return jsonify({"error": str(e)}), 400
        except DownloadFailedError as e:
            return jsonify({"error": str(e)}), 502
        except Exception as e:
            log.error(f"Blocklist update failed: {e}", exc_info=True)
            return jsonify({"error": str(e)}), 500

    @bp.route("/api/settings/adblock/domains", methods=["GET"])
    @with_service
    def domains(svc):
        try:
            page = int(request.args.get("page", 1))
            limit = int(request.args.get("limit", 100))
        except ValueError:
            return jsonify({"error": "page and limit must be integers"}), 400
        return jsonify(svc.search_domains(request.args.get("search", ""), page, limit))

    return bp
