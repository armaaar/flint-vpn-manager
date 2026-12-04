"""DevicesModule wiring: unlock/lock, event-driven invalidation, peers."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from modules.devices.adapters.outbound.legacy_bridges import LegacyAssignments
from modules.devices.adapters.outbound.peers import LanNetworks
from modules.devices.module import DevicesModule, build_router_adapter
from shared.events import AssignmentChanged, EventBus, GroupDeleted
from shared.module import UnlockContext


def _unlock(m):
    m.on_unlock(UnlockContext(router=MagicMock(), bridges={"legacy_registry": MagicMock()}))


def test_unlock_lock():
    m = DevicesModule(events=EventBus())
    assert m.service() is None
    _unlock(m)
    assert m.service() is not None
    m.on_lock()
    assert m.service() is None


def test_events_invalidate_cache():
    bus = EventBus()
    m = DevicesModule(events=bus)
    bus.publish(AssignmentChanged("aa:bb:cc:dd:ee:01", "g1"))   # locked: no-op
    _unlock(m)
    with patch.object(m.service(), "invalidate") as inv:
        bus.publish(AssignmentChanged("aa:bb:cc:dd:ee:01", "g1"))
        bus.publish(GroupDeleted("g1"))
    assert inv.call_count == 2


def test_router_adapter_uses_hub_tools():
    hub = SimpleNamespace(uci=1, iproute=2, service_ctl=3)
    with patch("modules.devices.module.RouterDeviceInventory") as Inv:
        build_router_adapter(hub)
    Inv.assert_called_once_with(1, 2, 3, hub)


def test_lan_networks_peer():
    lan = MagicMock()
    lan.get_networks.return_value = [{"id": "lan"}]
    assert LanNetworks(lambda: lan)() == [{"id": "lan"}]
    assert LanNetworks(lambda: None)() == []


def test_legacy_assignments_bridge():
    reg = MagicMock()
    reg.get_service.return_value._resolve_device_assignments.return_value = {"m": "g"}
    with patch("shared.persistence.profile_store.load", return_value={"profiles": []}):
        assert LegacyAssignments(reg)() == {"m": "g"}


def test_bootstrap_wires_peers():
    import bootstrap
    mods = {m.name: m for m in bootstrap.build_modules()}
    names = [m.name for m in bootstrap.build_modules()]
    assert names.index("devices") < names.index("lan_access")
    devices, lan = mods["devices"], mods["lan_access"]
    assert devices._lan_service() is None and lan._devices_service() is None
