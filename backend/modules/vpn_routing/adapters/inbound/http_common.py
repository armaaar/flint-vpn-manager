"""Shared bits of VPN routing's blueprints: the locked-session guard.

``service()`` returns the unlocked session's ``VPNService`` or None
(locked → 401).
"""

from __future__ import annotations

import functools
from typing import Callable, Optional

from flask import jsonify

LOCKED = {"error": "Session locked. POST /api/unlock first."}


def guards(service: Callable[[], Optional[object]]):
    """(require_unlocked, get_service, get_router) bound to *service*."""

    def require_unlocked(f):
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            if service() is None:
                return jsonify(LOCKED), 401
            return f(*args, **kwargs)
        return wrapper

    def get_service():
        svc = service()
        if svc is None:
            raise RuntimeError("Service not initialized. Unlock first.")
        return svc

    def get_router():
        return get_service().router

    return require_unlocked, get_service, get_router
