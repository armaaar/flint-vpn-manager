"""DnsFilteringService against a real ConfigStore (tmp file) and fake ports."""

from datetime import datetime
from unittest.mock import MagicMock

import pytest

from modules.dns_filtering.adapters.outbound.config_store import ConfigFilterStore
from modules.dns_filtering.application.service import (
    DnsFilteringService, DownloadFailedError, NoSourcesError,
)
from modules.dns_filtering.domain import blocklist as bl
from shared.persistence.config_store import ConfigStore

TODAY = datetime(2026, 4, 9, 12, 0)
HOSTS = "# c\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.com\n0.0.0.0 localhost\n"


@pytest.fixture
def cfg(tmp_path):
    return ConfigStore(tmp_path / "config.json", defaults={"router_ip": "192.168.8.1"})


@pytest.fixture
def router():
    r = MagicMock()
    r.has_blocklist.return_value = True
    return r


@pytest.fixture
def fetch():
    return MagicMock(return_value=HOSTS)


@pytest.fixture
def targets():
    return MagicMock(return_value=set())


@pytest.fixture
def make(cfg, router, fetch, targets):
    def _make(section=None, now=TODAY):
        if section is not None:
            cfg.update(adblock=section)
        return DnsFilteringService(router, ConfigFilterStore(lambda: cfg), fetch, targets,
                                   now=lambda: now)
    return _make


def _ab(cfg):
    return cfg.get().get("adblock", {})


class TestDomain:
    def test_parse_hosts(self):
        assert bl.parse_hosts(HOSTS + "plain.example\nnodot\n") == {
            "ads.example.com", "tracker.example.com", "plain.example"}

    def test_render_is_dual_stack_sorted(self):
        out = bl.render({"b.test", "a.test"}, ["hagezi-light"])
        lines = [l for l in out.splitlines() if l and not l.startswith("#")]
        assert lines == ["0.0.0.0 a.test", ":: a.test", "0.0.0.0 b.test", ":: b.test"]

    def test_clean_custom(self):
        assert bl.clean_custom([" Ads.Example.com ", "nodot", "", "x.test"]) == ["ads.example.com", "x.test"]

    def test_source_url(self):
        assert bl.source_url("hagezi-light").startswith("https://")
        assert bl.source_url("https://example.com/l.txt") == "https://example.com/l.txt"


class TestSettings:
    def test_presets_and_legacy_migration(self, make, cfg):
        out = make({"blocklist_url": "https://example.com/l.txt"}).get_settings()
        assert "hagezi-light" in out["presets"]
        assert out["blocklist_sources"] == ["https://example.com/l.txt"]
        assert _ab(cfg) == {"blocklist_sources": ["https://example.com/l.txt"]}

    def test_update(self, make, cfg):
        out = make({"blocklist_url": "x"}).update_settings(
            {"blocklist_sources": ["hagezi-pro"], "custom_domains": [" A.test ", "bad"]})
        assert out == {"blocklist_sources": ["hagezi-pro"], "custom_domains": ["a.test"]}
        assert _ab(cfg) == out


class TestBuild:
    def test_no_sources(self, make):
        assert make({}).build_blocklist() == (None, 0, [])

    def test_custom_only_dedupes(self, make, fetch):
        content, count, failed = make({"custom_domains": ["ads.example.com", "ADS.example.com"]}).build_blocklist()
        assert count == 1 and failed == [] and "0.0.0.0 ads.example.com" in content
        fetch.assert_not_called()

    def test_downloads_preset_url(self, make, fetch):
        content, count, failed = make({"blocklist_sources": ["hagezi-light"]}).build_blocklist()
        assert count == 2
        fetch.assert_called_once_with(bl.PRESETS["hagezi-light"]["url"])

    def test_failed_source_reported(self, make, fetch):
        fetch.side_effect = RuntimeError("timeout")
        content, count, failed = make({"blocklist_sources": ["hagezi-light"],
                                       "custom_domains": ["fallback.example"]}).build_blocklist()
        assert failed == ["hagezi-light"] and count == 1


class TestUpdateNow:
    def test_uploads_and_records(self, make, router, cfg):
        out = make({"blocklist_sources": ["hagezi-light"]}).update_now()
        assert out["success"] and out["entries"] == 2 and out["last_updated"]
        router.upload_blocklist.assert_called_once()
        assert _ab(cfg)["blocklist_hash"] == bl.content_hash(router.upload_blocklist.call_args[0][0])

    def test_unchanged_skips_upload(self, make, router, cfg):
        svc = make({"blocklist_sources": ["hagezi-light"]})
        svc.update_now()
        router.upload_blocklist.reset_mock()
        svc.update_now()
        router.upload_blocklist.assert_not_called()

    def test_errors(self, make, fetch):
        with pytest.raises(NoSourcesError):
            make({}).update_now()
        fetch.side_effect = RuntimeError("down")
        with pytest.raises(DownloadFailedError):
            make({"blocklist_sources": ["hagezi-light"]}).update_now()


class TestDailyUpdate:
    def test_first_check_skips_when_router_has_list(self, make, router, fetch):
        svc = make({"blocklist_sources": ["hagezi-light"]})
        svc.daily_update()
        fetch.assert_not_called()
        svc.daily_update()  # same day → nothing
        fetch.assert_not_called()

    def test_first_check_downloads_when_router_empty(self, make, router):
        router.has_blocklist.return_value = False
        make({"blocklist_sources": ["hagezi-light"]}).daily_update()
        router.upload_blocklist.assert_called_once()

    def test_next_day_downloads(self, make, router, cfg):
        svc = make({"blocklist_sources": ["hagezi-light"]})
        svc.daily_update()                    # day 1, router has list
        svc._now = lambda: datetime(2026, 4, 10, 0, 5)
        svc.daily_update()                    # day 2
        router.upload_blocklist.assert_called_once()
        assert _ab(cfg)["last_updated"].startswith("2026-04-10")

    def test_restart_same_day_after_update_skips(self, make, fetch):
        make({"blocklist_sources": ["hagezi-light"], "last_updated": "2026-04-09T03:00:00"}).daily_update()
        fetch.assert_not_called()

    def test_no_sources(self, make, fetch, router):
        router.has_blocklist.return_value = False
        make({"custom_domains": ["a.test"]}).daily_update()
        fetch.assert_not_called()
        router.upload_blocklist.assert_not_called()


class TestSync:
    def test_syncs_targets(self, make, router, targets):
        targets.return_value = {"wgclient1", "main"}
        make({}).sync()
        router.sync_adblock.assert_called_once_with({"wgclient1", "main"})

    def test_redownloads_when_router_lost_list(self, make, router, targets, cfg):
        targets.return_value = {"main"}
        router.has_blocklist.return_value = False
        make({"blocklist_sources": ["hagezi-light"]}).sync()
        router.upload_blocklist.assert_called_once()
        assert _ab(cfg)["domain_count"] == 2
        router.sync_adblock.assert_called_once_with({"main"})

    def test_never_raises(self, make, targets):
        targets.side_effect = RuntimeError("ssh")
        make({}).sync()


class TestSearch:
    def test_pages(self, make, router):
        router.search_domains.return_value = (250, ["a.test"])
        out = make({}).search_domains(" ADS ", 2, 100)
        router.search_domains.assert_called_once_with("ads", 100, 100)
        assert out == {"domains": ["a.test"], "total": 250, "page": 2, "limit": 100, "has_more": True}

    def test_limit_capped_and_errors_empty(self, make, router):
        router.search_domains.side_effect = RuntimeError("ssh")
        assert make({}).search_domains("", 1, 9999)["total"] == 0
        assert router.search_domains.call_args[0][2] == 500
