"""Site classifiers: ad blocklist + Netify application catalogue.

Data comes from the router (the app's merged blocklist, GL's bundled Netify
catalogue) and is cached under ``backend/data/`` — never committed (Netify
data is not ours to redistribute). Classification is per **site**
(registrable domain) and exact: a blocked ``ads.example.com`` doesn't make
all of ``example.com`` an advertiser.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from pathlib import Path
from typing import Callable, Optional

from modules.activity.application.ports import Classification

log = logging.getLogger("flintvpn")

BLOCKLIST_ROUTER = "/etc/fvpn/blocklist.hosts"
NETIFY_DIRS = ("/etc/netifyd", "/usr/share/netifyd")   # first one with the files wins
NETIFY_FILES = ("netify-apps.conf", "netify-categories.json", "app-metadata.json")
_DOM_RE = re.compile(r"^dom:(\d+):(\S+)$")
_APP_RE = re.compile(r"^app:(\d+):(\S+)$")

AD_CATEGORY = "advertiser"
MAX_AGE_SECONDS = 86400


def parse_blocklist(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.startswith("#"):
            out.add(parts[1].lower().rstrip("."))
    return out


def parse_netify(apps_conf: str, categories_json: str, metadata_json: str = "") -> dict[str, tuple[Optional[str], Optional[str]]]:
    """→ {domain: (category, app label)}."""
    app_tag: dict[int, str] = {}
    domains: dict[str, int] = {}
    for line in apps_conf.splitlines():
        m = _DOM_RE.match(line)
        if m:
            d = m.group(2).lower().lstrip("*.").rstrip(".")
            domains.setdefault(d, int(m.group(1)))
            continue
        m = _APP_RE.match(line)
        if m:
            app_tag[int(m.group(1))] = m.group(2).split(".", 1)[-1]

    cats = json.loads(categories_json) if categories_json.strip() else {}
    cat_name = {cid: tag for tag, cid in (cats.get("application_tag_index") or {}).items()}
    app_cat: dict[int, str] = {}
    for cid, app_ids in cats.get("application_index") or []:
        name = cat_name.get(cid)
        if name:
            for a in app_ids:
                app_cat.setdefault(a, name)

    labels: dict[int, str] = {}
    if metadata_json.strip():
        try:
            for item in json.loads(metadata_json):
                if isinstance(item, dict) and "id" in item and item.get("label"):
                    labels[int(item["id"])] = item["label"]
        except ValueError:
            pass

    return {d: (app_cat.get(a), labels.get(a) or app_tag.get(a)) for d, a in domains.items()}


class RouterDataClassifier:
    """Blocklist → advertiser, then Netify domain → category/app."""

    def __init__(self, data_dir: Path, fetch: Callable[[str], Optional[bytes]]):
        self._dir = Path(data_dir)
        self._fetch = fetch          # router path → bytes (None if missing)
        self._lock = threading.Lock()
        self._blocked: Optional[set[str]] = None
        self._netify: Optional[dict] = None

    # ── data ─────────────────────────────────────────────────────────────

    def refresh(self, force: bool = False) -> bool:
        """Pull the blocklist and Netify catalogue from the router into the cache.

        Returns True only if the cached data changed; no-op while it's < 1 day old.
        """
        import time
        marker = self._dir / "blocklist.hosts"
        if not force and marker.exists() and time.time() - marker.stat().st_mtime < MAX_AGE_SECONDS:
            return False
        self._dir.mkdir(parents=True, exist_ok=True)
        changed = False
        data = self._fetch(BLOCKLIST_ROUTER)
        if data:
            changed |= self._write("blocklist.hosts", data)
        for d in NETIFY_DIRS:
            blobs = {f: self._fetch(f"{d}/{f}") for f in NETIFY_FILES}
            if blobs["netify-apps.conf"] and blobs["netify-categories.json"]:
                (self._dir / "netify").mkdir(exist_ok=True)
                for f, b in blobs.items():
                    if b:
                        changed |= self._write(f"netify/{f}", b)
                break
        if changed:
            with self._lock:
                self._blocked = None
                self._netify = None
        return changed

    def _write(self, rel: str, data: bytes) -> bool:
        """Atomic write; returns True if the content changed (mtime is bumped either way)."""
        p = self._dir / rel
        if p.exists() and p.read_bytes() == data:
            os.utime(p)
            return False
        tmp = p.with_name(f".{p.name}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)
        return True

    def _read(self, rel: str) -> str:
        p = self._dir / rel
        return p.read_text(errors="replace") if p.exists() else ""

    def _load(self) -> None:
        with self._lock:
            if self._blocked is None:
                self._blocked = parse_blocklist(self._read("blocklist.hosts"))
            if self._netify is None:
                try:
                    self._netify = parse_netify(self._read("netify/netify-apps.conf"),
                                                self._read("netify/netify-categories.json"),
                                                self._read("netify/app-metadata.json"))
                except ValueError as e:
                    log.warning(f"Activity: Netify catalogue unreadable: {e}")
                    self._netify = {}

    # ── port ─────────────────────────────────────────────────────────────

    def classify(self, site: str) -> Optional[Classification]:
        self._load()
        s = (site or "").lower()
        hit = self._netify.get(s) or self._netify.get(f"www.{s}")
        if s in self._blocked:
            return Classification(AD_CATEGORY, hit[1] if hit else None, "blocklist")
        if hit and (hit[0] or hit[1]):
            return Classification(hit[0], hit[1], "netify")
        return None
