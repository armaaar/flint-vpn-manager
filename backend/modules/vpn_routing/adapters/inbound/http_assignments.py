"""Device → group assignment. Listing, labels and reserved IPs live in
``modules/devices``."""

import logging
from typing import Callable, Optional

from flask import Blueprint, jsonify, request

import shared.persistence.profile_store as ps
from modules.vpn_routing.adapters.inbound.http_common import guards
from modules.vpn_routing.application.vpn_service import NotFoundError
from shared.events import AssignmentChanged, bus

log = logging.getLogger("flintvpn")


def create_blueprint(service: Callable[[], Optional[object]]) -> Blueprint:
    """PUT /api/devices/<mac>/profile — device → group assignment."""
    devices_bp = Blueprint("device_assignment", __name__)
    require_unlocked, get_service, _ = guards(service)

    @devices_bp.route("/api/devices/<mac>/profile", methods=["PUT"])
    @require_unlocked
    def api_assign_device(mac):
        """Assign a device to a profile.

        Body: {profile_id: "uuid" or null}
        """
        try:
            mac = ps.validate_mac(mac)
        except ValueError:
            return jsonify({"error": f"Invalid MAC address: {mac}"}), 400

        data = request.json
        profile_id = data.get("profile_id")

        try:
            get_service().assign_device(mac, profile_id)
            # Modules react (devices cache, split VPN device sets, …)
            bus.publish(AssignmentChanged(mac, profile_id))
            return jsonify({"success": True})
        except NotFoundError:
            return jsonify({"error": "Profile not found"}), 404
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    return devices_bp
