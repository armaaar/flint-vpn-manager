"""Resolver: the VPN gateway's IPv4 addresses from the host's resolver."""

from __future__ import annotations

import socket


def resolve(host: str) -> list[str]:
    return socket.gethostbyname_ex(host)[2]
