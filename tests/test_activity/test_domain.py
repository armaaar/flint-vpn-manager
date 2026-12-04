"""Activity domain: chunk/dnsmasq/conntrack parsing, attribution, ingest."""

from datetime import datetime, timedelta

import pytest

from modules.activity.domain.attribution import AnswerIndex, is_internet_destination, split_vpn_slot
from modules.activity.domain.chunk import ChunkFormatError, parse_chunk
from modules.activity.domain.conntrack_log import parse_conntrack_line
from modules.activity.domain.dnsmasq_log import parse_dnsmasq_lines, syslog_time_to_utc
from modules.activity.domain.ingest import IngestContext, ingest_chunk
from modules.activity.domain.model import (
    ChunkId, ConnEventKind, DnsOutcome, Scope, ScopeKind, TimeRange,
)

from tests.test_activity.fixtures import (
    CONN_LINES, DNS_LINES, LAPTOP_IP, LAPTOP_MAC, PHONE_IP, PHONE_MAC, SITE2_IP, SITE_IP, make_chunk,
)

REF = datetime(2026, 12, 4, 12, 31, 0)
TZ = timedelta(hours=1)


class TestModel:
    def test_scope_parse(self):
        assert Scope.parse("all") == Scope(ScopeKind.ALL)
        assert Scope.parse("device", "AA-BB-CC-DD-EE-01").id == LAPTOP_MAC
        with pytest.raises(ValueError):
            Scope.parse("group")
        with pytest.raises(ValueError):
            Scope.parse("planet", "x")

    def test_bucket_sizes(self):
        assert TimeRange.last(3600, REF).bucket_seconds() == 60
        assert TimeRange.last(86400, REF).bucket_seconds() == 900
        assert TimeRange.last(7 * 86400, REF).bucket_seconds() == 3 * 3600

    def test_chunk_id_roundtrip(self):
        cid = ChunkId("1703d48f-7918", 42)
        assert ChunkId.parse(str(cid)) == cid


class TestChunk:
    def test_sections(self):
        c = parse_chunk(make_chunk(dns={"cfg01411c": DNS_LINES}, conn=CONN_LINES))
        assert c.complete and c.header.seq == 1 and c.header.tz_offset == TZ
        assert len(c.dns["cfg01411c"]) == len(DNS_LINES)
        assert len(c.conn) == len(CONN_LINES)
        assert "Example-PC" in c.clients

    def test_incomplete(self):
        assert parse_chunk(make_chunk(complete=False)).complete is False

    def test_not_a_chunk(self):
        with pytest.raises(ChunkFormatError):
            parse_chunk("hello\n")


class TestDnsmasq:
    def test_parses_queries_and_outcomes(self):
        qs = parse_dnsmasq_lines(DNS_LINES, "cfg01411c", REF, TZ)
        by = [(q.qname, q.outcome) for q in qs]
        assert by == [
            ("www.example.com", DnsOutcome.FORWARDED),
            ("ads.example.net", DnsOutcome.BLOCKED),
            ("nope.example", DnsOutcome.NXDOMAIN),
            ("router.example", DnsOutcome.UNANSWERED),
            ("www.example.com", DnsOutcome.CACHED),
        ]
        assert qs[0].answers == [SITE_IP] and qs[0].upstream == "10.2.0.1"
        assert qs[0].ts == datetime(2026, 12, 4, 12, 30, 19)  # 13:30:19 local at +0100
        assert qs[2].qtype == "AAAA"

    def test_year_rollover(self):
        ref = datetime(2027, 1, 1, 0, 0, 30)
        assert syslog_time_to_utc("Dec", 31, "23:59:50", ref, timedelta(0)).year == 2026


class TestConntrack:
    def test_new_and_destroy(self):
        new = parse_conntrack_line(CONN_LINES[0])
        assert new.kind is ConnEventKind.NEW and new.id == 111 and new.dport == 443
        assert new.src == LAPTOP_IP and new.dst == SITE_IP and new.reply_dst == "203.0.113.2"
        d = parse_conntrack_line(CONN_LINES[1])
        assert (d.bytes_orig, d.bytes_reply, d.packets_reply) == (1500, 90000, 20)

    def test_ipv6_and_garbage(self):
        line = ("[1796387430.5]\t[DESTROY] udp      17 src=2001:db8::10 dst=2001:db8:1::1 "
                "sport=1 dport=443 packets=1 bytes=96 src=2001:db8:1::1 dst=2001:db8::10 "
                "sport=443 dport=1 packets=1 bytes=124 mark=8192 zone=8192 id=7")
        ev = parse_conntrack_line(line)
        assert ev.src == "2001:db8::10" and ev.bytes_reply == 124
        assert parse_conntrack_line("garbage") is None


class TestAttribution:
    def test_device_answer_preferred_then_global(self):
        idx = AnswerIndex()
        t = REF
        idx.add(PHONE_MAC, SITE_IP, "other.example", t - timedelta(minutes=1))
        idx.add(LAPTOP_MAC, SITE_IP, "www.example.com", t - timedelta(minutes=5))
        assert idx.lookup(LAPTOP_MAC, SITE_IP, t) == "www.example.com"
        assert idx.lookup(None, SITE_IP, t) == "other.example"
        assert idx.lookup(LAPTOP_MAC, SITE_IP, t + timedelta(hours=7)) is None

    def test_destinations(self):
        assert is_internet_destination("198.51.100.7") is False  # documentation range
        assert is_internet_destination("1.1.1.1") is True
        assert is_internet_destination("192.168.8.1") is False
        assert split_vpn_slot("10.250.1.2") == 1 and split_vpn_slot("203.0.113.2") is None


def _ctx(**over):
    ctx = IngestContext(
        site_of=lambda d: ".".join(d.split(".")[-2:]),
        zone_of=lambda ip: "lan" if ip.startswith("192.168.8.") or ip.startswith("2001:db8::") else None,
        group_at=lambda mac, ts: {"aa:bb:cc:dd:ee:01": "g-vpn", "aa:bb:cc:dd:ee:02": "g-direct"}.get(mac),
        egress_of=lambda g: {"g-vpn": "vpn:wgclient1", "g-direct": "wan"}.get(g),
        answers=AnswerIndex(),
        pending={},
    )
    for k, v in over.items():
        setattr(ctx, k, v)
    return ctx


@pytest.fixture
def internet(monkeypatch):
    """Treat documentation ranges as internet so fixtures stay non-routable."""
    import modules.activity.domain.ingest as ing
    monkeypatch.setattr(ing, "is_internet_destination",
                        lambda ip: ip.startswith(("198.51.100.", "203.0.113.")))


class TestIngest:
    def test_dns_rows_attributed(self, internet):
        batch = ingest_chunk(parse_chunk(make_chunk(dns={"cfg01411c": DNS_LINES})), _ctx())
        assert batch.chunk_id == ChunkId("b00t", 1)
        names = [r.query.qname for r in batch.dns]
        assert "router.example" not in names  # router's own query dropped
        first = batch.dns[0]
        assert (first.mac, first.group_id, first.zone, first.site) == (
            LAPTOP_MAC, "g-vpn", "lan", "example.com")
        blocked = batch.dns[1]
        assert blocked.mac == PHONE_MAC and blocked.query.outcome is DnsOutcome.BLOCKED

    def test_connections_paired_attributed_and_filtered(self, internet):
        ctx = _ctx()
        batch = ingest_chunk(parse_chunk(make_chunk(dns={"x": DNS_LINES}, conn=CONN_LINES)), ctx)
        done = {c.conn_id: c for c in batch.connections}
        assert set(done) == {111, 333}
        c = done[111]
        assert c.domain == "www.example.com" and c.site == "example.com"
        assert (c.bytes_up, c.bytes_down) == (1500, 90000)
        assert c.egress == "vpn:wgclient1" and c.ts_start and c.ts_end
        assert done[333].ts_start is None and done[333].egress == "split:1"
        assert ("b00t", 444) in ctx.pending and ("b00t", 111) not in ctx.pending
        assert batch.skipped_lines == 1
        assert ("b00t", 111) in batch.pending_deletes

    def test_destroy_in_later_chunk_closes_pending(self, internet):
        ctx = _ctx()
        ingest_chunk(parse_chunk(make_chunk(conn=CONN_LINES[4:5])), ctx)
        later = (f"[1796387500.0]\t[DESTROY] tcp      6 src={LAPTOP_IP} dst={SITE2_IP} sport=50001 "
                 f"dport=443 packets=1 bytes=10 src={SITE2_IP} dst=203.0.113.2 sport=443 dport=50001 "
                 f"packets=1 bytes=20 id=444")
        batch = ingest_chunk(parse_chunk(make_chunk(seq=2, time=1796387460, conn=[later])), ctx)
        assert [c.conn_id for c in batch.connections] == [444]
        assert batch.connections[0].ts_start is not None

    def test_new_boot_drops_old_pending(self, internet):
        ctx = _ctx()
        ingest_chunk(parse_chunk(make_chunk(conn=CONN_LINES[4:5])), ctx)
        batch = ingest_chunk(parse_chunk(make_chunk(boot="n3w", seq=1)), ctx)
        assert ("b00t", 444) in batch.pending_deletes and not ctx.pending

    def test_presence_and_names(self):
        batch = ingest_chunk(parse_chunk(make_chunk()), _ctx())
        [p] = batch.presence
        assert p.mac == LAPTOP_MAC and p.online and p.total_rx == 1000 and p.group_id == "g-vpn"
        assert batch.names == {LAPTOP_MAC: "Example-PC", PHONE_MAC: "phone-host"}

    def test_parse_neigh_presence(self):
        from modules.activity.domain.snapshot import parse_neigh_presence
        m = parse_neigh_presence([
            "2001:db8::5 dev br-fvpn_iot lladdr aa:bb:cc:dd:ee:05 STALE",
            "10.0.5.5 dev br-fvpn_iot lladdr AA:BB:CC:DD:EE:05 REACHABLE",
            "10.0.5.6 dev br-fvpn_iot lladdr aa:bb:cc:dd:ee:06 STALE",
            "10.0.5.7 dev br-fvpn_iot  FAILED",
            "10.2.0.1 dev wgclient1 lladdr aa:bb:cc:dd:ee:09 REACHABLE",
        ])
        assert m == {"aa:bb:cc:dd:ee:05": ("10.0.5.5", "br-fvpn_iot", True),
                     "aa:bb:cc:dd:ee:06": ("10.0.5.6", "br-fvpn_iot", False)}

    def test_presence_beyond_gl_clients(self):
        """Devices off br-lan come from the neighbour table; any device that
        used the network in the chunk is online."""
        chunk = make_chunk(dns={"main": DNS_LINES}, neigh_extra=[
            "10.0.5.5 dev br-fvpn_iot lladdr aa:bb:cc:dd:ee:05 REACHABLE",
            "10.0.5.6 dev br-fvpn_iot lladdr aa:bb:cc:dd:ee:06 STALE",
        ])
        batch = ingest_chunk(parse_chunk(chunk), _ctx())
        by_mac = {p.mac: p for p in batch.presence}
        assert set(by_mac) == {LAPTOP_MAC, PHONE_MAC, "aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:06"}
        iot = by_mac["aa:bb:cc:dd:ee:05"]
        assert iot.online and iot.iface == "br-fvpn_iot" and iot.total_rx is None
        assert not by_mac["aa:bb:cc:dd:ee:06"].online
        phone = by_mac[PHONE_MAC]  # in leases only, but queried DNS
        assert phone.online and phone.ip == PHONE_IP and phone.zone == "lan"
        assert by_mac[LAPTOP_MAC].total_rx == 1000  # gl-clients sample wins, no duplicate

    def test_gl_clients_offline_but_neighbour_reachable(self):
        """gl-clients goes stale on this firmware; a REACHABLE neighbour wins."""
        clients = ('{"clients": {"x": {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.10",'
                   ' "online": false, "iface": "5G", "total_rx": "5", "total_tx": "6"}}}')
        [p] = ingest_chunk(parse_chunk(make_chunk(clients=clients)), _ctx()).presence
        assert p.online and p.iface == "5G" and p.total_rx == 5 and p.ip == LAPTOP_IP


class TestEgress:
    def test_parse_addrs(self):
        from modules.activity.domain.snapshot import parse_addrs
        from tests.test_activity.fixtures import ADDR_LINES
        m = parse_addrs(ADDR_LINES)
        assert m["203.0.113.2"] == "eth1" and m["192.168.8.1"] == "br-lan"
        assert m["2001:db8::1"] == "br-lan" and m["10.2.0.2"] in ("wgclient1", "protonwg0")

    def test_egress_of_flow(self):
        from modules.activity.domain.attribution import egress_of_flow
        ifaces = {"203.0.113.2": "eth1", "10.2.0.2": "wgclient1", "192.168.8.1": "br-lan"}
        assert egress_of_flow("10.250.2.2", ifaces, "vpn:g") == "split:2"
        assert egress_of_flow("10.2.0.2", ifaces, "vpn:wgclient3") == "vpn:wgclient3"
        assert egress_of_flow("10.2.0.2", ifaces, "wan") == "vpn:wgclient1"
        assert egress_of_flow("203.0.113.2", ifaces, "vpn:wgclient1") == "wan"   # tunnel down: leak
        assert egress_of_flow("192.168.8.10", ifaces, "vpn:x") == "vpn:x"        # not NATed
        assert egress_of_flow("192.168.8.1", ifaces, "wan") == "wan"

    def test_vpn_group_leaking_to_wan_is_reported_as_wan(self, internet):
        from modules.activity.domain.chunk import parse_chunk
        from modules.activity.domain.ingest import ingest_chunk
        from tests.test_activity.fixtures import ADDR_LINES, CONN_LINES, make_chunk
        ctx = _ctx()
        batch = ingest_chunk(parse_chunk(make_chunk(conn=CONN_LINES, addr=ADDR_LINES)), ctx)
        done = {c.conn_id: c for c in batch.connections}
        # laptop is in the VPN group, but its flow was NATed to the WAN address
        assert done[111].egress == "wan"
        assert done[333].egress == "split:1"
