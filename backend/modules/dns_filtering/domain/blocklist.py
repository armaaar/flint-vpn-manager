"""Pure blocklist rules: presets, parsing hosts files, merging, rendering.

The merged list is a hosts file (``0.0.0.0 d`` + ``:: d`` per domain) that
per-group dnsmasq instances load with ``addn-hosts``.
"""

from __future__ import annotations

import hashlib
from typing import Iterable

PRESETS = {
    "hagezi-light": {
        "name": "HaGeZi Light",
        "description": "Balanced — minimal false positives (~140K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt",
    },
    "hagezi-multi": {
        "name": "HaGeZi Multi",
        "description": "Recommended — ads, trackers, analytics (~320K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/multi.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/multi.txt",
    },
    "hagezi-pro": {
        "name": "HaGeZi Pro",
        "description": "Aggressive — comprehensive blocking (~420K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
    },
    "hagezi-ultimate": {
        "name": "HaGeZi Ultimate",
        "description": "Maximum blocking — may have false positives (~580K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/ultimate.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/ultimate.txt",
    },
    "hagezi-tif": {
        "name": "HaGeZi Threat Intelligence",
        "description": "Malware, cryptojacking, scam, phishing (~1.1M domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/tif.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/tif.txt",
    },
    "steven-black": {
        "name": "Steven Black Unified",
        "description": "Popular community list — ads + malware (~90K domains)",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "info_url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
}


def source_url(source: str) -> str:
    """A preset id → its URL; anything else is already a URL."""
    return PRESETS.get(source, {}).get("url", source)


def parse_hosts(text: str) -> set[str]:
    """Domains of a hosts file or a plain domain list (comments skipped)."""
    out: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            d = parts[1].lower()
            if d and d != "localhost":
                out.add(d)
        elif len(parts) == 1 and "." in parts[0]:
            out.add(parts[0].lower())
    return out


def clean_custom(domains: Iterable[str]) -> list[str]:
    """User-entered domains: trimmed, lowercased, must contain a dot."""
    return [d.strip().lower() for d in domains if d.strip() and "." in d.strip()]


def render(domains: set[str], sources: list[str]) -> str:
    """The merged hosts file, dual-stack, sorted."""
    ordered = sorted(domains)
    head = ("# Flint VPN Manager merged blocklist\n"
            f"# Sources: {', '.join(sources)}\n"
            f"# Domains: {len(ordered)}\n\n")
    return head + "".join(f"0.0.0.0 {d}\n:: {d}\n" for d in ordered)


def content_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def migrate_legacy(section: dict) -> bool:
    """Old configs had one ``blocklist_url``; now ``blocklist_sources``.
    Mutates *section*; True if it changed."""
    if "blocklist_url" in section and "blocklist_sources" not in section:
        url = section.pop("blocklist_url")
        section["blocklist_sources"] = [url] if url else []
        return True
    return False
