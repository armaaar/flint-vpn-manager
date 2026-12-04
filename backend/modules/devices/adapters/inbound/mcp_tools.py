"""Device tools — list, label, reserve / release an IP."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from mcp_server.api_client import FlintAPI


def register(mcp: FastMCP, api: FlintAPI) -> None:
    @mcp.tool()
    def flint_list_devices() -> str:
        """List all devices on the network with their current group assignment.

        Returns a JSON array of devices, each with:
        - mac, ip, hostname, label, device_class
        - online (bool), speed (Mbps), signal (dBm, WiFi only)
        - profile_id (group they're assigned to, or null if unassigned)
        - network_zone (which WiFi network they're on)

        Data is fetched live from the router (DHCP leases + ARP + gl-clients).
        """
        result = api.get("/api/devices")
        return json.dumps(result, indent=2)

    @mcp.tool()
    def flint_label_device(
        mac: str,
        label: str,
        device_class: str | None = None,
    ) -> str:
        """Set a custom display name and device class for a device.

        Labels sync bidirectionally with the GL.iNet router UI.

        Args:
            mac: Device MAC address.
            label: Custom name (e.g. "Alice's Laptop", "Living Room TV").
            device_class: Device type — "computer", "phone", "tablet", "printer",
                         "tv", "speaker", "camera", "iot", "game_console", or null.
        """
        body: dict = {"label": label}
        if device_class is not None:
            body["device_class"] = device_class
        result = api.put(f"/api/devices/{mac}/label", json=body)
        return json.dumps(result, indent=2)

    @mcp.tool()
    def flint_reserve_device_ip(mac: str, ip: str) -> str:
        """Reserve a static IP for a device via DHCP static lease.

        The device will always receive this IP when it connects to the network.
        The IP must be a valid IPv4 address within one of the router's LAN subnets.

        Args:
            mac: Device MAC address (e.g. "AA:BB:CC:DD:EE:FF").
            ip: IPv4 address to reserve (e.g. "192.168.8.100").
        """
        result = api.put(f"/api/devices/{mac}/reserved-ip", json={"ip": ip})
        return json.dumps(result, indent=2)

    @mcp.tool()
    def flint_release_device_ip(mac: str) -> str:
        """Release a previously reserved static IP for a device.

        Args:
            mac: Device MAC address (e.g. "AA:BB:CC:DD:EE:FF").
        """
        result = api.delete(f"/api/devices/{mac}/reserved-ip")
        return json.dumps(result, indent=2)
