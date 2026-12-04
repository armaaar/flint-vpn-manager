"""LanAccessModule wiring: unlock, lock, NetworksChanged, RouterAPI accessor."""

from unittest.mock import MagicMock, patch

from modules.lan_access.module import LanAccessModule
from shared.events import EventBus, NetworksChanged
from shared.module import UnlockContext


def test_unlock_builds_service_and_reapplies():
    m = LanAccessModule(events=EventBus())
    with patch("modules.lan_access.module.LanAccessService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    Svc.return_value.reapply_all.assert_called_once()
    assert m.service() is Svc.return_value
    m.on_lock()
    assert m.service() is None


def test_reapply_failure_keeps_service():
    m = LanAccessModule(events=EventBus())
    with patch("modules.lan_access.module.LanAccessService") as Svc:
        Svc.return_value.reapply_all.side_effect = RuntimeError("ssh")
        m.on_unlock(UnlockContext(router=MagicMock()))
    assert m.service() is Svc.return_value


def test_network_change_publishes_event():
    bus = EventBus()
    seen = []
    bus.subscribe(NetworksChanged, seen.append)
    m = LanAccessModule(events=bus)
    with patch("modules.lan_access.module.LanAccessService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    Svc.call_args.kwargs["on_networks_changed"]()
    assert seen == [NetworksChanged()]


def test_router_api_lan_access_is_the_module_adapter():
    """Legacy readers (``router.lan_access.get_networks()``) get the module's
    adapter, built once over the hub's tools."""
    from modules.vpn_routing.adapters.outbound.router_api import RouterAPI
    from types import SimpleNamespace
    hub = SimpleNamespace(uci=1, iptables=2, service_ctl=3, ip6tables=4)
    with patch("modules.lan_access.module.RouterLanAccess") as Adapter:
        first = RouterAPI.lan_access.fget(hub)
        again = RouterAPI.lan_access.fget(hub)
    assert first is again is Adapter.return_value
    Adapter.assert_called_once_with(hub.uci, hub.iptables, hub.service_ctl, hub,
                                    ip6tables=hub.ip6tables)


def test_device_source_is_the_devices_module():
    from modules.lan_access.adapters.outbound.peers import ModuleDevices
    devices = MagicMock()
    devices.get_dhcp_leases.return_value = [{"mac": "aa:bb:cc:dd:ee:01"}]
    src = ModuleDevices(lambda: devices)
    assert src.get_dhcp_leases() == [{"mac": "aa:bb:cc:dd:ee:01"}]
    src.get_client_details(); src.get_arp_entries()
    devices.get_client_details.assert_called_once(); devices.get_arp_entries.assert_called_once()
    locked = ModuleDevices(lambda: None)
    assert (locked.get_dhcp_leases(), locked.get_client_details(), locked.get_arp_entries()) == ([], {}, [])
