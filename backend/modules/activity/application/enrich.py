"""RefreshEnrichment — label stored sites (category/app) and IPs (geo/ASN).

Labels live in their own tables joined at query time, so refreshing a
source re-labels all history without rewriting events.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Callable, Optional

from modules.activity.application.ports import ActivityRepository, DomainClassifier, GeoLocator
from modules.activity.domain.model import utcnow

log = logging.getLogger("flintvpn")

# How often to ask the sources to refresh; each adapter skips while its data is fresh.
DATA_REFRESH_EVERY = timedelta(days=1)
BATCH = 5000


class RefreshEnrichment:
    def __init__(self, repo: ActivityRepository, classifier: DomainClassifier, geo: GeoLocator,
                 clock: Callable[[], datetime] = utcnow):
        self._repo = repo
        self._classifier = classifier
        self._geo = geo
        self._clock = clock
        self._last_data_refresh: Optional[datetime] = None

    def run(self) -> dict:
        now = self._clock()
        if self._last_data_refresh is None or now - self._last_data_refresh > DATA_REFRESH_EVERY:
            for name, src, side in (("classifier", self._classifier, "sites"), ("geo", self._geo, "ips")):
                try:
                    if src.refresh():   # True = new data installed → re-label history
                        self._repo.reset_enrichment(**{"sites": side == "sites", "ips": side == "ips"})
                except Exception as e:
                    log.warning(f"Activity: {name} data refresh failed: {e}")
            self._last_data_refresh = now

        sites = self._repo.unclassified_sites(BATCH)
        if sites:
            self._repo.save_classifications([(s, self._classifier.classify(s)) for s in sites])
        ips: list[str] = []
        if self._geo.available():
            ips = self._repo.unlocated_ips(BATCH)
            if ips:
                self._repo.save_geo([(ip, self._geo.lookup(ip)) for ip in ips])
        return {"sites": len(sites), "ips": len(ips)}
