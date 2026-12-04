"""Flint VPN Manager MCP Server — manage your local network via Claude.

Exposes the Flint VPN Manager REST API as MCP tools so a Claude session with no
project context can manage VPN tunnels, device routing, LAN access, and
network settings on a GL.iNet Flint 2 router.

Requires the Flask backend to be running at http://localhost:5000.

Usage:
    python -m mcp_server.server          # stdio transport (for Claude Code)
"""

from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

from mcp_server.api_client import FlintAPI
from mcp_server.tools import (
    session,
    groups,
    tunnels,
    servers,
    devices,
    settings,
    logs,
)
from modules.activity.adapters.inbound import mcp_tools as activity_tools
from modules.devices.adapters.inbound import mcp_tools as device_tools
from modules.dns_filtering.adapters.inbound import mcp_tools as adblock
from modules.lan_access.adapters.inbound import mcp_tools as lan_access
from modules.split_vpn.adapters.inbound import mcp_tools as split_vpn
from modules.vpn_bypass.adapters.inbound import mcp_tools as vpn_bypass

BASE_URL = os.environ.get("FLINTVPN_API_URL", "http://localhost:5000")

mcp = FastMCP(
    "flint-vpn-manager",
    instructions=(
        "Flint VPN Manager — manage ProtonVPN tunnels and device routing on a "
        "GL.iNet Flint 2 router.\n\n"
        "WORKFLOW:\n"
        "1. Call flint_get_status to check if the app is locked or unlocked.\n"
        "2. If locked, call flint_unlock with the master password.\n"
        "3. Use flint_list_groups and flint_list_devices to see the current state.\n"
        "4. Manage groups, tunnels, devices, servers, settings, adblock, "
        "LAN networks, VPN bypass exceptions, Split VPNs, logs, and per-device "
        "activity (DNS lookups, connections, usage — flint_activity_*).\n\n"
        "IMPORTANT: The router is the source of truth for tunnel state and "
        "device assignments. All reads are live from the router via SSH — "
        "data returned is a point-in-time snapshot, not a live stream."
    ),
)

api = FlintAPI(BASE_URL)

# Register all tool modules
session.register(mcp, api)
groups.register(mcp, api)
tunnels.register(mcp, api)
servers.register(mcp, api)
devices.register(mcp, api)
settings.register(mcp, api)
adblock.register(mcp, api)
lan_access.register(mcp, api)
vpn_bypass.register(mcp, api)
split_vpn.register(mcp, api)
logs.register(mcp, api)
activity_tools.register(mcp, api)
device_tools.register(mcp, api)

if __name__ == "__main__":
    mcp.run()
