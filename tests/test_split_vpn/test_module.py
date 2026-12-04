"""SplitVpnModule wiring: unlock (secrets, reapply, monitor), lock, events."""

from unittest.mock import MagicMock, patch

from modules.split_vpn.module import SplitVpnModule
from shared.events import AssignmentChanged, EventBus, GroupDeleted
from shared.module import UnlockContext


def _unlocked(bus=None, **kw):
    m = SplitVpnModule(events=bus or EventBus(), **kw)
    p = patch("modules.split_vpn.module.SplitVpnService")
    Svc = p.start()
    m.on_unlock(UnlockContext(router=MagicMock(), secrets={"split_vpn_credentials": {"sv_1": {}}}))
    p.stop()
    return m, Svc.return_value


def test_unlock_loads_secrets_and_reapplies():
    m, svc = _unlocked(start_jobs=False)
    svc.load_secrets.assert_called_once_with({"split_vpn_credentials": {"sv_1": {}}})
    svc.reapply_all.assert_called_once()
    assert m.service() is svc
    m.on_lock()
    assert m.service() is None


def test_monitor_job_lifecycle():
    with patch("modules.split_vpn.module.BackgroundJob") as Job:
        m, _ = _unlocked()
        Job.return_value.start.assert_called_once()
        m.on_lock()
        Job.return_value.stop.assert_called_once()


def test_events_reach_service():
    bus = EventBus()
    m, svc = _unlocked(bus, start_jobs=False)
    bus.publish(GroupDeleted("g1"))
    svc.on_group_deleted.assert_called_once_with("g1")
    bus.publish(AssignmentChanged("aa:bb:cc:dd:ee:01", "g1"))
    svc.on_assignment_changed.assert_called_once()


def test_assign_route_publishes_assignment_changed(monkeypatch):
    import modules.vpn_routing.adapters.inbound.http_assignments as devices
    from flask import Flask
    seen = []
    monkeypatch.setattr(devices.bus, "publish", seen.append)
    app = Flask(__name__)
    app.register_blueprint(devices.devices_bp)
    with patch("routes._helpers._registry", MagicMock(session_unlocked=True)), \
            patch("modules.vpn_routing.adapters.inbound.http_assignments.get_service") as gs:
        r = app.test_client().put("/api/devices/aa:bb:cc:dd:ee:01/profile", json={"profile_id": "g1"})
    assert r.status_code == 200, r.json
    gs.return_value.assign_device.assert_called_once()
    assert seen == [AssignmentChanged("aa:bb:cc:dd:ee:01", "g1")]
