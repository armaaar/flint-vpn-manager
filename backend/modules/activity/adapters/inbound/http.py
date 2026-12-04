"""Flask blueprint: ``/api/activity/*``.

Thin: parse the query string into a ``Scope`` + ``TimeRange``, call a use
case, return JSON. ``session()`` returns the unlocked session's use cases
or None (locked → 401).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

from modules.activity.domain.model import Scope, TimeRange, utcnow

RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400,
          "90d": 90 * 86400, "365d": 365 * 86400}
LOCKED = ({"error": "Session locked. POST /api/unlock first."}, 401)


def _parse_time(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def parse_scope(args) -> Scope:
    return Scope.parse(args.get("scope", "all"), args.get("id") or None)


def parse_range(args, now: Optional[datetime] = None) -> TimeRange:
    if args.get("start"):
        start = _parse_time(args["start"])
        end = _parse_time(args["end"]) if args.get("end") else (now or utcnow())
        if end - start > timedelta(days=3660):
            raise ValueError("Range too long")
        return TimeRange(start, end)
    key = args.get("range", "24h")
    if key not in RANGES:
        raise ValueError(f"Unknown range: {key!r}")
    return TimeRange.last(RANGES[key], now)


def _int(args, key: str, default: int) -> int:
    try:
        return int(args.get(key, default))
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be an integer") from None


def create_blueprint(session: Callable[[], Optional[object]]) -> Blueprint:
    bp = Blueprint("activity", __name__)

    def with_session(fn):
        s = session()
        if s is None:
            return jsonify(LOCKED[0]), LOCKED[1]
        try:
            return jsonify(fn(s))
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    @bp.get("/api/activity/summary")
    def summary():
        a = request.args
        return with_session(lambda s: s.queries.summary(parse_scope(a), parse_range(a), _int(a, "top", 15)))

    @bp.get("/api/activity/dns")
    def dns():
        a = request.args
        return with_session(lambda s: s.queries.dns(
            parse_scope(a), parse_range(a), a.get("q") or None, a.get("outcome") or None,
            _int(a, "limit", 100), _int(a, "offset", 0)))

    @bp.get("/api/activity/connections")
    def connections():
        a = request.args
        return with_session(lambda s: s.queries.connections(
            parse_scope(a), parse_range(a), a.get("q") or None,
            _int(a, "limit", 100), _int(a, "offset", 0)))

    @bp.get("/api/activity/domain/<site>")
    def domain(site):
        a = request.args
        return with_session(lambda s: s.queries.domain(site, parse_scope(a), parse_range(a)))

    @bp.get("/api/activity/status")
    def status():
        return with_session(lambda s: s.capture.status())

    @bp.put("/api/activity/capture")
    def capture():
        body = request.get_json(silent=True) or {}
        if not isinstance(body.get("enabled"), bool):
            return jsonify({"error": "enabled (bool) is required"}), 400

        def run(s):
            if body["enabled"]:
                s.capture.enable()
                s.trigger_collect()
            else:
                s.capture.disable()
            return s.capture.status()
        return with_session(run)

    @bp.post("/api/activity/collect")
    def collect():
        def run(s):
            r = s.collector.run()
            return {"chunks": r.chunks, "dns": r.dns, "connections": r.connections,
                    "skipped": r.skipped, "errors": r.errors, "safety_tripped": r.safety_tripped}
        return with_session(run)

    return bp
