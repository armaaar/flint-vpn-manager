"""VPN routing MCP tools: groups, tunnels, servers, device assignment."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from mcp_server.api_client import FlintAPI
from modules.vpn_routing.adapters.inbound import (
    mcp_assignments, mcp_groups, mcp_servers, mcp_tunnels,
)


def register(mcp: FastMCP, api: FlintAPI) -> None:
    for tools in (mcp_groups, mcp_tunnels, mcp_servers, mcp_assignments):
        tools.register(mcp, api)
