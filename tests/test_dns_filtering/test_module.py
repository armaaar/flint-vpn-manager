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


def test_filter_targets_bridge(monkeypatch):
    from modules.dns_filtering.adapters.outbound import legacy_bridges
    import shared.persistence.profile_store as ps
    monkeypatch.setattr(ps, "load", lambda: {"profiles": [
        {"id": "a", "adblock": True, "type": "vpn", "router_info": {"vpn_protocol": "wireguard", "rule_name": "fvpn_rule_1"}},
        {"id": "b", "adblock": True, "type": "vpn", "router_info": {"vpn_protocol": "wireguard-tcp", "tunnel_name": "protonwg0"}},
        {"id": "c", "adblock": True, "type": "no_vpn"},
        {"id": "d", "adblock": True, "type": "no_internet"},
        {"id": "e", "adblock": False, "type": "vpn", "router_info": {"rule_name": "fvpn_rule_2"}},
    ]})
    router = MagicMock()
    router.uci.show.return_value = {"fvpn_rule_1": {"via": "wgclient1"}, "fvpn_rule_2": {"via": "wgclient2"}}
    assert legacy_bridges.filter_targets(router)() == {"wgclient1", "protonwg0", "main"}
