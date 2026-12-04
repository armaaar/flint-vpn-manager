"""SSE stream — live tunnel health, kill switch, names, server info, smart
protocol status and the device list, every 10s."""

import json
import logging
import time
from typing import Callable, Optional

from flask import Blueprint, Response

import shared.persistence.profile_store as ps
from consts import PROFILE_TYPE_VPN
from modules.vpn_routing.adapters.inbound.device_tracker import get_tracker

log = logging.getLogger("flintvpn")


def create_blueprint(service: Callable[[], Optional[object]],
                     devices_service: Callable[[], Optional[object]]) -> Blueprint:
    """``devices_service()`` is the devices module's service (None if locked)."""
    stream_bp = Blueprint("stream", __name__)

    @stream_bp.route("/api/stream")
    def api_stream():
        """Server-Sent Events stream for live tunnel health + device updates.

        Pushes updates every 10 seconds with:
        - Tunnel health per VPN profile (green/amber/red)
        - Device count changes
        """
        if service() is None:
            return Response("data: {\"error\": \"locked\"}\n\n", mimetype="text/event-stream", status=401)

        def generate():
            while True:
                try:
                    # Trigger a device tracker poll to refresh client details
                    tracker = get_tracker()
                    if tracker:
                        tracker.poll_once()

                    svc = service()
                    if svc is None:
                        yield f"data: {json.dumps({'error': 'locked'})}\n\n"
                        return

                    # Build the canonical profile list once per tick
                    data = ps.load()
                    merged_profiles = svc.build_profile_list(data)
                    tunnel_health = {}
                    kill_switch_state = {}
                    profile_names = {}
                    server_info = {}
                    for p in merged_profiles:
                        if p.get("type") != PROFILE_TYPE_VPN:
                            continue
                        pid = p["id"]
                        if "health" in p:
                            tunnel_health[pid] = p["health"]
                        if "kill_switch" in p:
                            kill_switch_state[pid] = p["kill_switch"]
                        if p.get("name"):
                            profile_names[pid] = p["name"]
                        if p.get("server"):
                            server_info[pid] = p["server"]

                    # Smart Protocol: check pending retries and switch protocols
                    try:
                        svc.tick_smart_protocol()
                    except Exception:
                        pass

                    # Device list: refresh on every SSE tick (10s)
                    devices = devices_service()
                    all_devices = []
                    if devices is not None:
                        devices.invalidate()
                        all_devices = devices.list_devices()

                    # Smart Protocol retry status for the frontend
                    smart_status = {}
                    try:
                        smart_status = svc.get_smart_protocol_status()
                    except Exception:
                        pass

                    event_data = {
                        "tunnel_health": tunnel_health,
                        "kill_switch": kill_switch_state,
                        "profile_names": profile_names,
                        "server_info": server_info,
                        "devices": all_devices,
                        "device_count": len(all_devices),
                        "smart_protocol_status": smart_status,
                        "timestamp": time.time(),
                    }
                    yield f"data: {json.dumps(event_data)}\n\n"
                except Exception as e:
                    log.warning(f"SSE tick failed: {e}")
                    yield f"data: {json.dumps({'error': 'update failed'})}\n\n"

                time.sleep(10)

        return Response(generate(), mimetype="text/event-stream")

    return stream_bp
