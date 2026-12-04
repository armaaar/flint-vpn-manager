"""MCP tools for activity — run in the MCP server process, talk to the REST API.

Registered from ``mcp_server/server.py`` (the only activity import it may make).
"""

from __future__ import annotations

import json
from typing import Any

_SCOPE_DOC = """scope: "all" (whole network), "network" (LAN zone id, e.g. "lan"),
                "group" (group id from flint_list_groups) or "device" (MAC).
            id: the network zone / group id / MAC; omit for "all".
            range: 1h, 6h, 24h, 7d, 30d, 90d or 365d (default 24h)."""


def _params(scope: str, id: str | None, range: str, **extra: Any) -> dict:
    p = {"scope": scope, "range": range}
    if id:
        p["id"] = id
    p.update({k: v for k, v in extra.items() if v not in (None, "")})
    return p


def _doc(text: str) -> str:
    return text.strip()


def register(mcp, api) -> None:
    @mcp.tool(description=_doc(
        """What a device / group / network / the whole LAN talked to.

        Returns JSON: kpis (DNS queries, blocked, sites, devices, connections,
        bytes up/down, bytes with no known domain), time series, top_sites
        (by lookups) and top_sites_by_bytes (with category, app, server
        country), categories, countries, DNS outcomes, egress (traffic per
        route: a group's VPN, "wan" direct, "split:N"), top devices / groups /
        networks, router-counted usage, and labels (MAC → name, group id →
        name, zone → name).

        Args:
            """ + _SCOPE_DOC + """
            top: how many rows per top list (1–100).
        """))
    def flint_activity_summary(scope: str = "all", id: str | None = None, range: str = "24h",
                               top: int = 15) -> str:
        return json.dumps(api.get("/api/activity/summary", **_params(scope, id, range, top=top)), indent=2)

    @mcp.tool(description=_doc(
        """DNS lookup log, newest first.

        Each item: ts, mac, client_ip, group_id, zone, qname, site, qtype,
        outcome (forwarded / cached / blocked / local / nxdomain / nodata /
        unanswered), answers, category, app. Returns {total, items, labels}.

        Args:
            """ + _SCOPE_DOC + """
            search: substring of the domain, or an exact client IP.
            outcome: filter by outcome (e.g. "blocked").
            limit: page size (max 500). offset: rows to skip.
        """))
    def flint_activity_dns(scope: str = "all", id: str | None = None, range: str = "24h",
                           search: str | None = None, outcome: str | None = None,
                           limit: int = 100, offset: int = 0) -> str:
        return json.dumps(api.get("/api/activity/dns", **_params(
            scope, id, range, q=search, outcome=outcome, limit=limit, offset=offset)), indent=2)

    @mcp.tool(description=_doc(
        """Finished internet connections, newest first.

        Each item: ts_start, ts_end, mac, src_ip, group_id, zone, proto,
        dst_ip, dst_port, domain (null = no matching DNS lookup: encrypted
        DNS, hard-coded IP), site, egress (route actually taken), bytes_up,
        bytes_down, country, city, org, category, app.

        Args:
            """ + _SCOPE_DOC + """
            search: substring of the domain, or an exact destination IP.
            limit: page size (max 500). offset: rows to skip.
        """))
    def flint_activity_connections(scope: str = "all", id: str | None = None, range: str = "24h",
                                   search: str | None = None, limit: int = 100, offset: int = 0) -> str:
        return json.dumps(api.get("/api/activity/connections", **_params(
            scope, id, range, q=search, limit=limit, offset=offset)), indent=2)

    @mcp.tool(description=_doc(
        """Detail for one site (registrable domain, e.g. "example.com"):
        category/app, the names looked up under it, which devices used it, the
        server IPs it resolved to (with country/city/org) and first/last seen.

        Args:
            site: registrable domain.
            """ + _SCOPE_DOC))
    def flint_activity_domain(site: str, scope: str = "all", id: str | None = None,
                              range: str = "24h") -> str:
        return json.dumps(api.get(f"/api/activity/domain/{site}", **_params(scope, id, range)), indent=2)

    @mcp.tool()
    def flint_activity_status() -> str:
        """Activity capture status: capture_enabled, service_running, router
        buffer (spool files/bytes, live log bytes, chunks dropped by the 50 MB
        cap), last collect result and stored totals."""
        return json.dumps(api.get("/api/activity/status"), indent=2)

    @mcp.tool()
    def flint_activity_set_capture(enabled: bool) -> str:
        """Turn activity capture on or off.

        On: installs the router service and turns on dnsmasq query logging
        (restarts the router's DNS once — a short blip for the whole LAN).
        Off: collects what's buffered, then removes everything from the
        router. Stored history is kept either way.
        """
        return json.dumps(api.put("/api/activity/capture", json={"enabled": enabled}), indent=2)
