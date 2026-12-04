"""Device assignment + refresh tools (list/label/IP tools live in modules/devices)."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from mcp_server.api_client import FlintAPI


def register(mcp: FastMCP, api: FlintAPI) -> None:
    @mcp.tool()
    def flint_assign_device(mac: str, profile_id: str | None) -> str:
        """Assign a device to a group by MAC address.

        Updates the router's routing policy so the device's traffic routes
        through the group's VPN tunnel (or direct/blocked for NoVPN/NoInternet).

        Pass profile_id as null/None to unassign the device (routes via WAN).

        Args:
            mac: Device MAC address (e.g. "AA:BB:CC:DD:EE:FF").
            profile_id: Group ID to assign to, or null to unassign.
        """
        result = api.put(f"/api/devices/{mac}/profile", json={"profile_id": profile_id})
        return json.dumps(result, indent=2)

    @mcp.tool()
    def flint_refresh() -> str:
        """Trigger an immediate device discovery poll and server score refresh.

        Forces the app to re-scan DHCP leases, refresh tunnel handshakes,
        and update ProtonVPN server scores if stale. Also re-syncs adblock
        ipsets with current device assignments.
        """
        result = api.post("/api/refresh")
        return json.dumps(result, indent=2)
