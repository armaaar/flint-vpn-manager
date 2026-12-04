"""DnsFilteringModule wiring: unlock/lock, daily job, GroupChanged → sync."""

from unittest.mock import MagicMock, patch

from modules.dns_filtering.module import DnsFilteringModule
from shared.events import EventBus, GroupChanged
from shared.module import UnlockContext


def test_unlock_lock():
    m = DnsFilteringModule(events=EventBus(), start_jobs=False)
    with patch("modules.dns_filtering.module.DnsFilteringService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    assert m.service() is Svc.return_value
    m.on_lock()
    assert m.service() is None


def test_group_changed_syncs():
    bus = EventBus()
    m = DnsFilteringModule(events=bus, start_jobs=False)
    bus.publish(GroupChanged())  # locked: no-op
    with patch("modules.dns_filtering.module.DnsFilteringService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    bus.publish(GroupChanged("g1"))
    Svc.return_value.sync.assert_called_once()


def test_daily_job_started_and_stopped():
    m = DnsFilteringModule(events=EventBus())
    with patch("modules.dns_filtering.module.DnsFilteringService"), \
            patch("modules.dns_filtering.module.BackgroundJob") as Job:
        m.on_unlock(UnlockContext(router=MagicMock()))
        m.on_unlock(UnlockContext(router=MagicMock()))  # re-unlock: one job
    Job.return_value.start.assert_called_once()
    m.on_lock()
    Job.return_value.stop.assert_called_once()


def test_vpn_service_sync_publishes_group_changed(monkeypatch):
    from modules.vpn_routing.application.vpn_service import VPNService
    from shared.events import bus
    seen = []
    monkeypatch.setattr(bus, "publish", seen.append)
    VPNService.sync_adblock_to_router(MagicMock())
    assert seen == [GroupChanged()]


def test_adblock_targets_from_vpn_routing():
    from modules.dns_filtering.adapters.outbound.peers import AdblockTargets
    vpn = MagicMock()
    vpn.groups_by_id.return_value = {
        "a": {"adblock": True}, "b": {"adblock": True}, "c": {"adblock": True},
        "e": {"adblock": False},
    }
    vpn.dnsmasq_ifaces.return_value = {"a": "wgclient1", "b": "protonwg0", "c": "main", "e": "wgclient2"}
    assert AdblockTargets(vpn)() == {"wgclient1", "protonwg0", "main"}
    assert AdblockTargets(None)() == set()
    vpn.groups_by_id.return_value = {}
    assert AdblockTargets(vpn)() == set()


def test_vpn_routing_dnsmasq_ifaces(monkeypatch):
    """The group → dnsmasq instance map behind ``dnsmasq_ifaces()``."""
    from modules.vpn_routing.module import VpnRoutingModule
    import shared.persistence.profile_store as ps
    monkeypatch.setattr(ps, "load", lambda: {"profiles": [
        {"id": "a", "adblock": True, "type": "vpn", "router_info": {"vpn_protocol": "wireguard", "rule_name": "fvpn_rule_1"}},
        {"id": "b", "adblock": True, "type": "vpn", "router_info": {"vpn_protocol": "wireguard-tcp", "tunnel_name": "protonwg0"}},
        {"id": "c", "adblock": True, "type": "no_vpn"},
        {"id": "d", "adblock": True, "type": "no_internet"},
    ]})
    m = VpnRoutingModule(events=EventBus(), start_jobs=False)
    assert m.dnsmasq_ifaces() == {}           # locked
    m._service = MagicMock()
    m._service.router.uci.show.return_value = {"fvpn_rule_1": {"via": "wgclient1"}}
    ifaces = m.dnsmasq_ifaces()
    assert ifaces["a"] == "wgclient1" and ifaces["b"] == "protonwg0" and ifaces["c"] == "main"
