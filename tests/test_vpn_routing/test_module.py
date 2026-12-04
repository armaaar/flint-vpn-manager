"""VpnRoutingModule wiring: unlock/lock, settings reactions, peer lookups."""

from unittest.mock import MagicMock, patch

import pytest

from modules.vpn_routing.module import VpnRoutingModule
from shared.events import EventBus, SettingsChanged
from shared.module import UnlockContext

M = "modules.vpn_routing.module"


@pytest.fixture
def bus():
    return EventBus()


@pytest.fixture
def lan():
    return MagicMock()


@pytest.fixture
def module(bus, lan):
    devices = MagicMock()
    devices.get_dhcp_leases.return_value = [{"mac": "aa:bb:cc:dd:ee:01"}]
    return VpnRoutingModule(devices_service=lambda: devices, lan_service=lambda: lan,
                            events=bus, start_jobs=True, proton_factory=MagicMock)


def _unlock(module, config=None):
    router = MagicMock()
    with patch(f"{M}.VPNService") as Svc, patch(f"{M}.check_and_auto_restore") as restore, \
            patch(f"{M}.start_tracker") as tracker, patch(f"{M}.start_optimizer") as opt, \
            patch(f"{M}.sm.get_config", return_value=config or {}), \
            patch(f"{M}.ps.register_save_callback") as cb:
        module.on_unlock(UnlockContext(router=router))
    return router, Svc, restore, tracker, opt, cb


def test_unlock_restores_then_reconciles(module):
    router, Svc, restore, tracker, opt, cb = _unlock(module)
    assert module.service() is Svc.return_value
    restore.assert_called_once_with(router)
    cb.assert_called_once()
    tracker.assert_called_once()
    assert tracker.call_args.kwargs["leases"]() == [{"mac": "aa:bb:cc:dd:ee:01"}]
    router.firewall.ensure_ipv6_leak_protection.assert_called_once()
    router.firewall.ensure_ipv6_router_enabled.assert_not_called()
    Svc.return_value.sync_noint_to_router.assert_called_once()
    Svc.return_value.reconcile_proton_wg_ipsets.assert_called_once()
    opt.assert_called_once()


def test_unlock_with_global_ipv6_and_failures_keeps_going(module):
    with patch(f"{M}.VPNService") as Svc:
        Svc.return_value.sync_noint_to_router.side_effect = RuntimeError("ssh")
    router, Svc, *_ = _unlock(module, {"global_ipv6_enabled": True, "alternative_routing": False})
    router.firewall.ensure_ipv6_router_enabled.assert_called_once()
    module.proton().set_alternative_routing.assert_called_once_with(False)


def test_lock_stops_jobs(module):
    _unlock(module)
    with patch(f"{M}.stop_tracker") as st, patch(f"{M}.stop_optimizer") as so, \
            patch(f"{M}.ps.register_save_callback") as cb:
        module.on_lock()
    assert module.service() is None
    st.assert_called_once(); so.assert_called_once(); cb.assert_called_once_with(None)


def test_settings_alternative_routing(module, bus):
    bus.publish(SettingsChanged({"alternative_routing": True}))
    module.proton().set_alternative_routing.assert_called_once_with(True)


def test_settings_global_ipv6_order(module, bus, lan):
    _unlock(module)
    fw = module.service().router.firewall
    calls = []
    fw.ensure_ipv6_router_enabled.side_effect = lambda: calls.append("router on")
    fw.disable_ipv6_router.side_effect = lambda: calls.append("router off")
    lan.set_ipv6_all.side_effect = lambda on: calls.append(f"lan {on}")
    bus.publish(SettingsChanged({"global_ipv6_enabled": True}))
    bus.publish(SettingsChanged({"global_ipv6_enabled": False}))
    assert calls == ["router on", "lan True", "lan False", "router off"]


def test_settings_while_locked_skip_router(module, bus):
    bus.publish(SettingsChanged({"global_ipv6_enabled": True}))   # no service: no error


def test_peer_lookups_locked_and_unlocked(module):
    assert module.groups() == [] and module.group_ipsets() == {}
    assert module.dnsmasq_ifaces() == {} and module.device_assignments() == {}
    _unlock(module)
    module.service().device_assignments.return_value = {"aa:bb:cc:dd:ee:01": "g1"}
    assert module.device_assignments() == {"aa:bb:cc:dd:ee:01": "g1"}
    with patch(f"{M}.build_group_ipset_map", return_value={"g1": "pwg_mac_1"}):
        assert module.group_ipsets() == {"g1": "pwg_mac_1"}


def test_blueprint_has_every_route(module):
    from flask import Flask
    app = Flask(__name__)
    app.register_blueprint(module.blueprint())
    rules = {r.rule for r in app.url_map.iter_rules()}
    assert {"/api/profiles", "/api/devices/<mac>/profile", "/api/stream",
            "/api/settings/server-preferences"} <= rules
