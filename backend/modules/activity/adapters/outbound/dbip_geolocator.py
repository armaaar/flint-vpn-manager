"""DB-IP Lite geolocation (country/city + ASN), CC BY 4.0.

Attribution required wherever the data is shown: "IP geolocation by DB-IP"
(https://db-ip.com). Files are downloaded monthly into ``backend/data/geo/``
(gitignored) and read with ``maxminddb``.
"""

from __future__ import annotations

import gzip
import logging
import os
import shutil
import threading
import urllib.request
from datetime import date
from pathlib import Path
from typing import Callable, Optional

import maxminddb

from modules.activity.application.ports import Geo

log = logging.getLogger("flintvpn")

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
KINDS = ("city", "asn")
USER_AGENT = "flint-vpn-manager"
MAX_AGE_SECONDS = 30 * 86400


def _months(today: date) -> list[str]:
    prev = date(today.year - (today.month == 1), (today.month - 2) % 12 + 1, 1)
    return [today.strftime("%Y-%m"), prev.strftime("%Y-%m")]


class DbIpGeoLocator:
    def __init__(self, data_dir: Path, today: Callable[[], date] = date.today,
                 opener: Callable = urllib.request.urlopen):
        self._dir = Path(data_dir)
        self._today = today
        self._open = opener
        self._lock = threading.Lock()
        self._readers: dict[str, maxminddb.Reader] = {}

    def _path(self, kind: str) -> Path:
        return self._dir / f"dbip-{kind}-lite.mmdb"

    def available(self) -> bool:
        return all(self._path(k).exists() for k in KINDS)

    def refresh(self, force: bool = False) -> bool:
        """Download this month's files (falls back to last month's).

        Returns True if new data was installed; no-op while files are < 30 days old.
        """
        import time
        if not force and self.available() and all(
                time.time() - self._path(k).stat().st_mtime < MAX_AGE_SECONDS for k in KINDS):
            return False
        self._dir.mkdir(parents=True, exist_ok=True)
        ok = True
        for kind in KINDS:
            ok &= self._download(kind)
        with self._lock:
            for r in self._readers.values():
                r.close()
            self._readers.clear()
        return ok

    def _download(self, kind: str) -> bool:
        for ym in _months(self._today()):
            url = URL.format(kind=kind, ym=ym)
            tmp = self._dir / f".dbip-{kind}.download"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with self._open(req, timeout=120) as resp, open(tmp, "wb") as out:
                    with gzip.GzipFile(fileobj=resp) as gz:
                        shutil.copyfileobj(gz, out, 1 << 20)
                maxminddb.open_database(str(tmp)).close()   # validate before replacing
                os.replace(tmp, self._path(kind))
                log.info(f"Activity: DB-IP {kind} {ym} installed")
                return True
            except Exception as e:
                log.info(f"Activity: DB-IP {kind} {ym} unavailable: {e}")
                tmp.unlink(missing_ok=True)
        return False

    def _reader(self, kind: str) -> Optional[maxminddb.Reader]:
        with self._lock:
            r = self._readers.get(kind)
            if r is None and self._path(kind).exists():
                r = self._readers[kind] = maxminddb.open_database(str(self._path(kind)))
            return r

    def lookup(self, ip: str) -> Optional[Geo]:
        city_r, asn_r = self._reader("city"), self._reader("asn")
        try:
            c = city_r.get(ip) if city_r else None
            a = asn_r.get(ip) if asn_r else None
        except ValueError:
            return None
        if not c and not a:
            return None
        c, a = c or {}, a or {}
        return Geo(
            country=((c.get("country") or {}).get("iso_code")),
            city=((c.get("city") or {}).get("names") or {}).get("en"),
            asn=a.get("autonomous_system_number"),
            org=a.get("autonomous_system_organization"),
        )
