"""Registrable-domain resolver (``www.cdn.example.co.uk`` → ``example.co.uk``).

tldextract with its bundled Public Suffix List snapshot — no network fetch.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Optional

import tldextract


class TldExtractSiteResolver:
    def __init__(self):
        self._extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        self.site_of = lru_cache(maxsize=200_000)(self._site_of)

    def _site_of(self, domain: str) -> Optional[str]:
        d = (domain or "").strip().rstrip(".").lower()
        if not d:
            return None
        try:
            ipaddress.ip_address(d)
            return None
        except ValueError:
            pass
        ext = self._extract(d)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return None  # single-label / local names (lan, localhost, home.arpa hosts)
