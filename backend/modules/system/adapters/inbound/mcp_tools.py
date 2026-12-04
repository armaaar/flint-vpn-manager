"""System MCP tools: session, settings, logs."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from mcp_server.api_client import FlintAPI
from modules.system.adapters.inbound import mcp_logs, mcp_session, mcp_settings


def register(mcp: FastMCP, api: FlintAPI) -> None:
    for tools in (mcp_session, mcp_settings, mcp_logs):
        tools.register(mcp, api)
