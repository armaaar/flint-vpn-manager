"""BlocklistFetcher over HTTPS (``requests``)."""

from __future__ import annotations

TIMEOUT = 120


def fetch(url: str) -> str:
    import requests
    resp = requests.get(url, timeout=TIMEOUT)
    resp.raise_for_status()
    return resp.text
