"""VpnBypassModule wiring: unlock, lock, events."""

from unittest.mock import MagicMock, patch

from modules.vpn_bypass.module import VpnBypassModule
from shared.events import EventBus, GroupDeleted
from shared.module import UnlockContext


def _module():
    bus = EventBus()
    return VpnBypassModule(events=bus), bus


def test_unlock_builds_service_and_reapplies():
    m, _ = _module()
    with patch("modules.vpn_bypass.module.VpnBypassService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    Svc.return_value.reapply_all.assert_called_once()
    assert m.service() is Svc.return_value
    m.on_lock()
    assert m.service() is None


def test_group_deleted_event_reaches_service():
    m, bus = _module()
    with patch("modules.vpn_bypass.module.VpnBypassService") as Svc:
        m.on_unlock(UnlockContext(router=MagicMock()))
    bus.publish(GroupDeleted("g1"))
    Svc.return_value.on_group_deleted.assert_called_once_with("g1")


def test_group_deleted_while_locked_is_ignored():
    m, bus = _module()
    bus.publish(GroupDeleted("g1"))  # no error


def test_delete_profile_route_publishes_group_deleted(monkeypatch):
    import modules.vpn_routing.adapters.inbound.http_profiles as profiles
    published = []
    monkeypatch.setattr(profiles.bus, "publish", published.append)
    svc = MagicMock()
    from flask import Flask
    app = Flask(__name__)
    app.register_blueprint(profiles.profiles_bp)
    reg = MagicMock(session_unlocked=True)
    with patch("routes._helpers._registry", reg), \
            patch("modules.vpn_routing.adapters.inbound.http_profiles.get_service", return_value=svc):
        resp = app.test_client().delete("/api/profiles/g1")
    assert resp.status_code == 200
    assert published == [GroupDeleted("g1")]
