"""Enrichment adapters: blocklist/Netify classifier, DB-IP geolocator, bulk label updates."""

import json
import os
import time
from datetime import date, datetime

import pytest

from modules.activity.adapters.outbound.classifiers import (
    RouterDataClassifier, parse_blocklist, parse_netify,
)
from modules.activity.adapters.outbound.dbip_geolocator import DbIpGeoLocator, _months
from modules.activity.application.ports import Classification, Geo

APPS = """# netify apps
app:133:netify.netflix
app:200:netify.example-ads
dom:133:netflix.com
dom:133:*.nflxvideo.net
dom:200:ads.example.org
"""
CATS = json.dumps({
    "application_index": [[7, [133]], [3, [200]]],
    "application_tag_index": {"streaming-media": 7, "advertiser": 3},
})
META = json.dumps([{"id": 133, "label": "Netflix"}])
BLOCK = "# merged\n0.0.0.0 tracker.example\n:: tracker.example\n0.0.0.0 ads.example.com\n"


def test_parse_blocklist():
    assert parse_blocklist(BLOCK) == {"tracker.example", "ads.example.com"}


def test_parse_netify():
    m = parse_netify(APPS, CATS, META)
    assert m["netflix.com"] == ("streaming-media", "Netflix")
    assert m["nflxvideo.net"] == ("streaming-media", "Netflix")
    assert m["ads.example.org"] == ("advertiser", "example-ads")


def _files(extra=None):
    files = {
        "/etc/fvpn/blocklist.hosts": BLOCK.encode(),
        "/etc/netifyd/netify-apps.conf": APPS.encode(),
        "/etc/netifyd/netify-categories.json": CATS.encode(),
        "/etc/netifyd/app-metadata.json": META.encode(),
    }
    files.update(extra or {})
    return files


class TestClassifier:
    def test_refresh_then_classify(self, tmp_path):
        files = _files()
        c = RouterDataClassifier(tmp_path, files.get)
        assert c.refresh() is True
        assert c.classify("netflix.com") == Classification("streaming-media", "Netflix", "netify")
        assert c.classify("tracker.example") == Classification("advertiser", None, "blocklist")
        # a blocked subdomain doesn't label its whole site
        assert c.classify("example.com") is None
        assert c.classify("unknown.example") is None

    def test_refresh_skips_fresh_data_and_reports_unchanged(self, tmp_path):
        calls = []
        files = _files()
        c = RouterDataClassifier(tmp_path, lambda p: calls.append(p) or files.get(p))
        c.refresh()
        n = len(calls)
        assert c.refresh() is False and len(calls) == n          # fresh: not even fetched
        assert c.refresh(force=True) is False                     # fetched, same content

    def test_falls_back_to_usr_share(self, tmp_path):
        files = {"/usr/share/netifyd/netify-apps.conf": APPS.encode(),
                 "/usr/share/netifyd/netify-categories.json": CATS.encode()}
        c = RouterDataClassifier(tmp_path, files.get)
        assert c.refresh() is True
        assert c.classify("netflix.com").category == "streaming-media"


class TestGeo:
    def test_months_rolls_over_year(self):
        assert _months(date(2027, 1, 5)) == ["2027-01", "2026-12"]

    def test_unavailable_without_files(self, tmp_path):
        g = DbIpGeoLocator(tmp_path)
        assert not g.available()
        assert g.lookup("192.0.2.1") is None

    def test_refresh_skips_while_fresh(self, tmp_path):
        for k in ("city", "asn"):
            (tmp_path / f"dbip-{k}-lite.mmdb").write_bytes(b"x")

        def opener(*a, **k):
            raise AssertionError("must not download")
        assert DbIpGeoLocator(tmp_path, opener=opener).refresh() is False

    def test_failed_download_leaves_nothing(self, tmp_path):
        def opener(*a, **k):
            raise OSError("offline")
        g = DbIpGeoLocator(tmp_path, opener=opener)
        assert g.refresh() is False
        assert not g.available()
        assert not [p for p in os.listdir(tmp_path) if p.startswith(".")]


def test_bulk_label_updates_and_reset(tmp_path):
    from modules.activity.adapters.outbound.duckdb_repository import DuckDbActivityRepository
    repo = DuckDbActivityRepository(":memory:")
    with repo._tx() as cur:
        cur.execute("INSERT INTO site_info (site) VALUES ('example.com'), ('example.net')")
        cur.execute("INSERT INTO ip_info (ip) VALUES ('192.0.2.1')")
    assert sorted(repo.unclassified_sites(10)) == ["example.com", "example.net"]
    repo.save_classifications([("example.com", Classification("web", "Example", "netify")),
                               ("example.net", None)])
    repo.save_geo([("192.0.2.1", Geo("NL", "Amsterdam", 64500, "Example Org"))])
    assert repo.unclassified_sites(10) == [] and repo.unlocated_ips(10) == []
    with repo._cur() as cur:
        assert cur.execute("SELECT category, app FROM site_info WHERE site='example.com'").fetchone() == ("web", "Example")
        assert cur.execute("SELECT country, asn FROM ip_info").fetchone() == ("NL", 64500)
    repo.reset_enrichment(sites=False, ips=True)
    assert repo.unclassified_sites(10) == [] and repo.unlocated_ips(10) == ["192.0.2.1"]
