"""Device → group assignment (VPN routing; moves into that module).

Listing, labels and reserved IPs live in ``modules/devices``.
"""

from flask import Blueprint, request, jsonify

import shared.persistence.profile_store as ps
from modules.vpn_routing.application.vpn_service import NotFoundError
from routes._helpers import require_unlocked, get_service
from shared.events import AssignmentChanged, bus

devices_bp = Blueprint("device_assignment", __name__)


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
