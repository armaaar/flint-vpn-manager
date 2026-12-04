"""Activity use cases end-to-end against fake ports + in-memory DuckDB."""

from datetime import datetime, timedelta

import pytest

from modules.activity.adapters.outbound.duckdb_repository import DuckDbActivityRepository
from modules.activity.application.capture import CaptureControl
from modules.activity.application.collect import LIVE_LOG_LIMIT, CollectActivity
from modules.activity.application.enrich import RefreshEnrichment
from modules.activity.application.queries import ActivityQueries
from modules.activity.domain.model import Scope, TimeRange

from tests.test_activity.fakes import FakeClassifier, FakeDirectory, FakeGeo, FakeSites, FakeSource
from tests.test_activity.fixtures import CONN_LINES, DNS_LINES, LAPTOP_MAC, PHONE_MAC, make_chunk

NOW = datetime(2026, 12, 4, 12, 35)
RANGE = TimeRange(NOW - timedelta(hours=1), NOW)


@pytest.fixture(autouse=True)
def internet(monkeypatch):
    import modules.activity.domain.ingest as ing
    monkeypatch.setattr(ing, "is_internet_destination",
                        lambda ip: ip.startswith(("198.51.100.", "203.0.113.")))


@pytest.fixture
def repo():
    r = DuckDbActivityRepository(":memory:")
    yield r
    r.close()


def _collector(source, repo, directory=None):
    return CollectActivity(source, repo, directory or FakeDirectory(), FakeSites(), clock=lambda: NOW)


def _source():
    return FakeSource({
        "b00t-1": make_chunk(seq=1, dns={"cfg01411c": DNS_LINES}, conn=CONN_LINES),
        "b00t-2": make_chunk(seq=2, time=1796387460),
    })


class TestCollect:
    def test_stores_and_acks_every_chunk(self, repo):
        src = _source()
        res = _collector(src, repo).run()
        assert (res.chunks, res.errors) == (2, [])
        assert src.acked == ["b00t-1", "b00t-2"] and not src.chunks
        st = repo.stats()
        assert st["dns_queries"] == 4 and st["connections"] == 2 and st["chunks"] == 2
        assert st["open_connections"] == 1

    def test_reingest_is_idempotent(self, repo):
        raw = make_chunk(seq=1, dns={"x": DNS_LINES}, conn=CONN_LINES)
        _collector(FakeSource({"b00t-1": raw}), repo).run()
        src = FakeSource({"b00t-1": raw})  # router still had it (crash before delete)
        res = _collector(src, repo).run()
        assert res.chunks == 0 and src.acked == ["b00t-1"]
        assert repo.stats()["dns_queries"] == 4

    def test_failed_fetch_keeps_chunk_and_stops(self, repo):
        src = _source()
        src.fail_fetch = {"b00t-1"}
        res = _collector(src, repo).run()
        assert res.chunks == 0 and res.errors and "b00t-1" in src.chunks and "b00t-2" in src.chunks

    def test_unreadable_chunk_is_dropped(self, repo):
        src = FakeSource({"b00t-1": "garbage\n"})
        res = _collector(src, repo).run()
        assert res.skipped == 1 and src.acked == ["b00t-1"]

    def test_safety_valve_disables_capture(self, repo):
        src = _source()
        src.live_log_bytes = LIVE_LOG_LIMIT + 1
        src.service_running = False
        res = _collector(src, repo).run()
        assert res.safety_tripped and src.uninstalled and res.chunks == 0

    def test_group_history_recorded_and_used(self, repo):
        _collector(_source(), repo).run()
        assert {(m, g) for m, g, _ in repo.group_history()} == {
            (LAPTOP_MAC, "g-vpn"), (PHONE_MAC, "g-direct")}

    def test_open_connection_survives_restart(self, repo):
        _collector(FakeSource({"b00t-1": make_chunk(conn=CONN_LINES[4:5])}), repo).run()
        later = ("[1796387500.0]\t[DESTROY] tcp      6 src=192.168.8.10 dst=203.0.113.9 sport=50001 "
                 "dport=443 packets=1 bytes=10 src=203.0.113.9 dst=203.0.113.2 sport=443 dport=50001 "
                 "packets=1 bytes=20 id=444")
        # fresh collector = app restarted: pending must come from storage
        _collector(FakeSource({"b00t-2": make_chunk(seq=2, conn=[later])}), repo).run()
        st = repo.stats()
        assert st["connections"] == 1 and st["open_connections"] == 0


class TestQueries:
    @pytest.fixture
    def q(self, repo):
        _collector(_source(), repo).run()
        RefreshEnrichment(repo, FakeClassifier(), FakeGeo(), clock=lambda: NOW).run()
        return ActivityQueries(repo, FakeDirectory())

    def test_summary_all(self, q):
        s = q.summary(Scope.parse("all"), RANGE)
        k = s["kpis"]
        assert k["queries"] == 4 and k["blocked"] == 1 and k["connections"] == 2
        assert k["bytes_down"] == 94000 and k["bytes_unattributed"] == 4300
        assert s["top_sites"][0]["site"] == "example.com" and s["top_sites"][0]["queries"] == 2
        assert s["top_sites_by_bytes"][0]["bytes"] == 91500
        assert s["top_sites_by_bytes"][0]["country"] == "NL"
        assert {c["category"] for c in s["categories"]} >= {"web", "ads"}
        assert s["countries"][0]["country"] == "NL"
        assert {d["id"] for d in s["top_devices"]} == {LAPTOP_MAC, PHONE_MAC}
        assert {g["id"] for g in s["top_groups"]} == {"g-vpn", "g-direct"}
        assert s["labels"]["groups"]["g-vpn"]["name"] == "Work VPN"
        assert s["labels"]["devices"][PHONE_MAC] == "phone-host"
        assert s["series"] and s["outcomes"]["blocked"] == 1
        assert {e["egress"] for e in s["egress"]} == {"vpn:wgclient1", "split:1"}

    def test_summary_scopes(self, q):
        dev = q.summary(Scope.parse("device", PHONE_MAC), RANGE)
        assert dev["kpis"]["queries"] == 2 and dev["top_devices"] is None
        grp = q.summary(Scope.parse("group", "g-vpn"), RANGE)
        assert grp["kpis"]["queries"] == 2 and grp["top_groups"] is None
        net = q.summary(Scope.parse("network", "lan"), RANGE)
        assert net["kpis"]["queries"] == 4
        assert q.summary(Scope.parse("network", "guest"), RANGE)["kpis"]["queries"] == 0

    def test_usage_from_presence(self, repo):
        clients = ('{"clients": {"x": {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.10", "online": true,'
                   ' "total_rx": "%d", "total_tx": "%d"}}}')
        src = FakeSource({
            "b-1": make_chunk(boot="b", seq=1, time=1796387400, clients=clients % (1000, 5000)),
            "b-2": make_chunk(boot="b", seq=2, time=1796387460, clients=clients % (1600, 9000)),
        })
        _collector(src, repo).run()
        s = ActivityQueries(repo, FakeDirectory()).summary(Scope.parse("all"), RANGE)
        [u] = s["usage"]
        assert (u["upload"], u["download"], u["online_minutes"]) == (600, 4000, 2)
        assert u["source"] == "router"

    def test_usage_falls_back_to_connections(self, q):
        """The phone has no gl-clients counters: its usage is its connection bytes."""
        s = q.summary(Scope.parse("all"), RANGE)
        by_mac = {u["mac"]: u for u in s["usage"]}
        phone = by_mac[PHONE_MAC]
        assert phone["source"] == "connections" and phone["online_minutes"] >= 1
        conns = q.connections(Scope.parse("device", PHONE_MAC), RANGE)["items"]
        assert phone["download"] == sum(c["bytes_down"] for c in conns) > 0
        # the laptop's gl-clients counters never move in these chunks → frozen, not trusted
        assert by_mac[LAPTOP_MAC]["source"] == "connections"

    def test_dns_list_filters(self, q):
        page = q.dns(Scope.parse("all"), RANGE, outcome="blocked")
        assert page["total"] == 1 and page["items"][0]["qname"] == "ads.example.net"
        assert page["items"][0]["category"] == "ads"
        assert q.dns(Scope.parse("all"), RANGE, search="www.")["total"] == 2
        assert q.dns(Scope.parse("all"), RANGE, limit=1)["items"].__len__() == 1

    def test_connections_list(self, q):
        page = q.connections(Scope.parse("all"), RANGE)
        assert page["total"] == 2
        first = page["items"][0]
        assert first["country"] == "NL" and first["org"] == "Example Org"

    def test_domain_detail(self, q):
        d = q.domain("example.com", Scope.parse("all"), RANGE)
        assert d["category"] == "web" and d["names"][0]["qname"] == "www.example.com"
        assert d["ips"][0]["ip"] == "198.51.100.7" and d["devices"][0]["id"] == LAPTOP_MAC
        with pytest.raises(ValueError):
            q.domain("", Scope.parse("all"), RANGE)


class TestEnrichAndCapture:
    def test_enrichment_labels_and_refreshes_once(self, repo):
        _collector(_source(), repo).run()
        cls = FakeClassifier()
        enr = RefreshEnrichment(repo, cls, FakeGeo(), clock=lambda: NOW)
        assert enr.run()["sites"] > 0 and enr.run()["sites"] == 0
        assert cls.refreshed == 1 and repo.stats()["unlabelled_ips"] == 0

    def test_disable_collects_first(self, repo):
        src = _source()
        cap = CaptureControl(src, repo, _collector(src, repo))
        cap.disable()
        assert src.uninstalled and not src.chunks
        st = cap.status()
        assert st["last_result"]["chunks"] == 2 and st["store"]["chunks"] == 2


def test_repair_skips_while_enable_runs():
    import threading
    from modules.activity.application.capture import CaptureControl
    from tests.test_activity.fakes import FakeSource

    started, release = threading.Event(), threading.Event()

    class SlowSource(FakeSource):
        repairs = 0

        def install(self):
            started.set()
            release.wait(5)

        def repair(self):
            SlowSource.repairs += 1
            return ["x"]

    cap = CaptureControl(SlowSource(), None, None)
    t = threading.Thread(target=cap.enable)
    t.start()
    started.wait(5)
    assert cap.repair() == []
    release.set()
    t.join()
    assert cap.repair() == ["x"] and SlowSource.repairs == 1
