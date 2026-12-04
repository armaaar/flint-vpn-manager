"""Activity adapters: router spool source, HTTP blueprint, legacy directory bridge."""

import gzip
import json
from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.activity.adapters.inbound.http import create_blueprint, parse_range
from modules.activity.adapters.outbound.legacy_device_directory import (
    LegacyDeviceDirectory, egress_for,
)
from modules.activity.adapters.outbound.router_log_source import (
    SCRIPT_PATH, SPOOL, RouterActivityLogSource, _script,
)
from modules.activity.adapters.outbound.site_resolver import TldExtractSiteResolver
from modules.activity.domain.model import ChunkId, ScopeKind

BOOT = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


class RecordingSsh:
    def __init__(self, responses=None):
        self.cmds: list[str] = []
        self.writes: dict[str, bytes] = {}
        self.responses = responses or {}
        self.bytes_out = b""

    def exec(self, cmd, *a, **k):
        self.cmds.append(cmd)
        for needle, out in self.responses.items():
            if needle in cmd:
                return out(cmd) if callable(out) else out
        return ""

    def exec_bytes(self, cmd, *a, **k):
        self.cmds.append(cmd)
        return self.bytes_out

    def write_bytes(self, path, data):
        self.writes[path] = data


def _source(ssh, logging_on=False):
    dns = MagicMock()
    dns.query_logging_enabled.return_value = logging_on
    dns.query_logging_health.return_value = {}
    return RouterActivityLogSource(ssh, dns), dns


class TestRouterLogSource:
    def test_scripts_are_packaged(self):
        assert "#FVPN-ACTIVITY 1" in _script("activity_spool.sh")
        assert "procd_open_instance conntrack" in _script("fvpn-activity.init")

    def test_install_deploys_service_before_logging(self):
        ssh = RecordingSsh()
        calls = []
        src, dns = _source(ssh)
        dns.set_query_logging.side_effect = lambda on: calls.append(("dns", on))
        ssh.write_bytes = lambda p, d: calls.append(("write", p))
        src.install()
        assert calls[0] == ("write", SCRIPT_PATH)
        assert ("write", "/etc/init.d/fvpn-activity") in calls
        assert calls[-1] == ("dns", True)
        assert any("/etc/init.d/fvpn-activity enable" in c for c in ssh.cmds)

    def test_install_keeps_logging_if_already_on(self):
        src, dns = _source(RecordingSsh(), logging_on=True)
        src.install()
        dns.set_query_logging.assert_not_called()

    def test_uninstall_stops_logging_first_and_cleans_up(self):
        ssh = RecordingSsh()
        src, dns = _source(ssh, logging_on=True)
        order = []
        dns.set_query_logging.side_effect = lambda on: order.append(len(ssh.cmds))
        src.uninstall()
        dns.set_query_logging.assert_called_once_with(False)
        assert order[0] == 0  # before any service command
        assert any("/etc/init.d/fvpn-activity stop" in c for c in ssh.cmds)
        assert "rm -rf /tmp/fvpn_activity /etc/fvpn/activity /tmp/fvpn_dnslog_*.log" in ssh.cmds

    def test_repair_noop_when_capture_off(self):
        ssh = RecordingSsh()
        src, _ = _source(ssh, logging_on=False)
        assert src.repair() == []
        assert ssh.cmds == []

    def test_repair_reapplies_drifted_dnsmasq(self):
        src, dns = _source(RecordingSsh(), logging_on=True)
        dns.query_logging_health.return_value = {"cfg01": True, "wgclient1": False}
        fixed = src.repair()
        dns.set_query_logging.assert_called_once_with(True)
        assert "dnsmasq logging: wgclient1" in fixed

    def test_status_parses(self):
        running = json.dumps({"fvpn-activity": {"instances": {
            "spool": {"running": True}, "conntrack": {"running": True}}}})
        ssh = RecordingSsh({
            "ubus call service list": running,
            "echo cap=": "cap=1\nfiles=3\nspool=4096\nlive=100\ndrops=2\ntime=1796387400\n",
        })
        s = _source(ssh)[0].status()
        assert s.capture_enabled and s.service_running
        assert (s.spool_files, s.spool_bytes, s.live_log_bytes, s.drops) == (3, 4096, 100, 2)
        assert s.router_time.year == 2026

    def test_list_chunks_sorted_and_filtered(self):
        ssh = RecordingSsh({"ls -1": f"{BOOT}-10.gz\n{BOOT}-9.gz\n.{BOOT}-11.tmp\njunk\n"})
        ids = _source(ssh)[0].list_chunks()
        assert [c.seq for c in ids] == [9, 10]

    def test_fetch_and_ack(self):
        ssh = RecordingSsh()
        ssh.bytes_out = gzip.compress(b"#FVPN-ACTIVITY 1\nhello\n")
        src = _source(ssh)[0]
        cid = ChunkId(BOOT, 4)
        assert src.fetch(cid).startswith("#FVPN-ACTIVITY 1")
        src.ack(cid)
        assert ssh.cmds == [f"cat {SPOOL}/{BOOT}-4.gz", f"rm -f {SPOOL}/{BOOT}-4.gz"]

    def test_fetch_truncated_gzip_returns_prefix(self):
        ssh = RecordingSsh()
        ssh.bytes_out = gzip.compress(b"#FVPN-ACTIVITY 1\n" + b"x" * 100000)[:-20]
        assert _source(ssh)[0].fetch(ChunkId(BOOT, 1)).startswith("#FVPN-ACTIVITY 1")

    def test_path_rejects_injection(self):
        with pytest.raises(ValueError):
            _source(RecordingSsh())[0].ack(ChunkId("x; rm -rf /", 1))


class TestSiteResolver:
    def test_registrable_domains(self):
        r = TldExtractSiteResolver()
        assert r.site_of("www.cdn.example.co.uk") == "example.co.uk"
        assert r.site_of("API.Example.COM.") == "example.com"
        assert r.site_of("192.0.2.1") is None
        assert r.site_of("printer.lan") is None
        assert r.site_of("") is None


class TestLegacyDirectory:
    def _registry(self):
        reg = MagicMock()
        svc = reg.get_service.return_value
        reg.devices.return_value = [
            {"mac": "AA:BB:CC:DD:EE:01", "profile_id": "g1", "display_name": "Example-PC"},
            {"mac": "aa:bb:cc:dd:ee:02", "profile_id": None, "display_name": "aa:bb:cc:dd:ee:02"},
        ]
        svc.build_profile_list.return_value = [
            {"id": "g1", "type": "vpn", "name": "Work", "router_info": {"tunnel_name": "wgclient1"}},
            {"id": "g2", "type": "no_internet", "name": "Kids"},
        ]
        reg.networks.return_value = [
            {"id": "lan", "subnet": "192.168.8.0/24", "ssids": [{"name": "Home-WiFi"}]},
        ]
        return reg

    def test_maps_devices_groups_networks(self):
        reg = self._registry()
        d = LegacyDeviceDirectory(reg, reg.devices, reg.networks)
        assert d.current_groups() == {"aa:bb:cc:dd:ee:01": "g1", "aa:bb:cc:dd:ee:02": None}
        assert d.names() == {"aa:bb:cc:dd:ee:01": "Example-PC"}
        g = {x.id: x for x in d.groups()}
        assert g["g1"].egress == "vpn:wgclient1" and g["g2"].egress == "blocked"
        n = d.networks()[0]
        assert (n.zone, n.name, n.cidrs) == ("lan", "Home-WiFi", ("192.168.8.0/24",))

    def test_slow_lookups_are_cached(self):
        reg = self._registry()
        d = LegacyDeviceDirectory(reg, reg.devices, reg.networks)
        d.groups(); d.groups()
        assert reg.get_service.return_value.build_profile_list.call_count == 1

    def test_egress_for_no_vpn(self):
        assert egress_for({"type": "no_vpn"}) == "wan"


class FakeSession:
    def __init__(self):
        self.queries = MagicMock()
        self.capture = MagicMock()
        self.collector = MagicMock()
        self.triggered = 0
        self.queries.summary.return_value = {"kpis": {}}
        self.capture.status.return_value = {"capture_enabled": True}

    def trigger_collect(self):
        self.triggered += 1


@pytest.fixture
def client_and_session():
    holder = {"s": FakeSession()}
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(lambda: holder["s"]))
    return app.test_client(), holder


class TestHttp:
    def test_locked_returns_401(self, client_and_session):
        client, holder = client_and_session
        holder["s"] = None
        assert client.get("/api/activity/summary").status_code == 401

    def test_summary_parses_scope_and_range(self, client_and_session):
        client, holder = client_and_session
        r = client.get("/api/activity/summary?scope=device&id=AA-BB-CC-DD-EE-01&range=7d&top=5")
        assert r.status_code == 200
        scope, tr, top = holder["s"].queries.summary.call_args.args
        assert scope.kind is ScopeKind.DEVICE and scope.id == "aa:bb:cc:dd:ee:01"
        assert tr.seconds == 7 * 86400 and top == 5

    def test_bad_scope_and_range_400(self, client_and_session):
        client, _ = client_and_session
        assert client.get("/api/activity/summary?scope=planet").status_code == 400
        assert client.get("/api/activity/summary?scope=group").status_code == 400
        assert client.get("/api/activity/summary?range=2y").status_code == 400
        assert client.get("/api/activity/dns?limit=abc").status_code == 400

    def test_dns_connections_domain(self, client_and_session):
        client, holder = client_and_session
        s = holder["s"]
        s.queries.dns.return_value = {"rows": []}
        s.queries.connections.return_value = {"rows": []}
        s.queries.domain.return_value = {"site": "example.com"}
        assert client.get("/api/activity/dns?q=exa&outcome=blocked&limit=50").status_code == 200
        assert s.queries.dns.call_args.args[2:] == ("exa", "blocked", 50, 0)
        assert client.get("/api/activity/connections?offset=100").status_code == 200
        assert client.get("/api/activity/domain/example.com?scope=group&id=g1").status_code == 200
        assert s.queries.domain.call_args.args[0] == "example.com"

    def test_capture_toggle(self, client_and_session):
        client, holder = client_and_session
        s = holder["s"]
        assert client.put("/api/activity/capture", json={}).status_code == 400
        assert client.put("/api/activity/capture", json={"enabled": True}).status_code == 200
        s.capture.enable.assert_called_once()
        assert s.triggered == 1
        client.put("/api/activity/capture", json={"enabled": False})
        s.capture.disable.assert_called_once()

    def test_status(self, client_and_session):
        client, _ = client_and_session
        assert client.get("/api/activity/status").get_json() == {"capture_enabled": True}

    def test_parse_range_custom(self):
        tr = parse_range({"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00+01:00"})
        assert tr.seconds == 23 * 3600


def test_changed_spool_script_restarts_running_service():
    import hashlib
    init_hash = hashlib.sha256(_script("fvpn-activity.init").encode()).hexdigest()
    ssh = RecordingSsh({"sha256sum /etc/init.d/fvpn-activity": init_hash,
                        "ubus call service list": json.dumps({"fvpn-activity": {"instances": {
                            "spool": {"running": True}, "conntrack": {"running": True}}}})})
    src, _ = _source(ssh, logging_on=True)
    assert "spool script" in src.repair()
    assert any("/etc/init.d/fvpn-activity restart" in c for c in ssh.cmds)


def test_mcp_tools_call_the_rest_api():
    from modules.activity.adapters.inbound import mcp_tools

    class FakeMcp:
        def __init__(self):
            self.tools = {}

        def tool(self, description=None):
            def deco(fn):
                self.tools[fn.__name__] = (fn, description or fn.__doc__)
                return fn
            return deco

    api = MagicMock()
    api.get.return_value = {"ok": True}
    api.put.return_value = {"capture_enabled": True}
    m = FakeMcp()
    mcp_tools.register(m, api)
    assert set(m.tools) == {"flint_activity_summary", "flint_activity_dns", "flint_activity_connections",
                            "flint_activity_domain", "flint_activity_status", "flint_activity_set_capture"}
    assert all(desc for _, desc in m.tools.values())
    m.tools["flint_activity_dns"][0](scope="device", id="aa:bb:cc:dd:ee:01", range="7d", outcome="blocked")
    api.get.assert_called_with("/api/activity/dns", scope="device", range="7d", id="aa:bb:cc:dd:ee:01",
                               outcome="blocked", limit=100, offset=0)
    m.tools["flint_activity_summary"][0]()
    assert "id" not in api.get.call_args.kwargs
    m.tools["flint_activity_set_capture"][0](enabled=False)
    api.put.assert_called_with("/api/activity/capture", json={"enabled": False})
