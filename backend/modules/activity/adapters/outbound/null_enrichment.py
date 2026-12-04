"""Placeholder enrichment until the GeoIP / classifier adapters land."""

from __future__ import annotations


class NoGeo:
    def available(self) -> bool:
        return False

    def lookup(self, ip):
        return None

    def refresh(self) -> bool:
        return False


class NoClassifier:
    def classify(self, site):
        return None

    def refresh(self) -> bool:
        return False
