"""/api/devices blueprint."""

from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.devices.adapters.inbound.http import create_blueprint


@pytest.fixture
def svc():
    return MagicMock()


@pytest.fixture
def client(svc):
    holder = MagicMock(return_value=svc)
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(holder))
    c = app.test_client()
    c.holder = holder
    return c


def test_locked(client):
    client.holder.return_value = None
    assert client.get("/api/devices").status_code == 401


def test_list(client, svc):
    svc.list_devices.return_value = [{"mac": "aa:bb:cc:dd:ee:01"}]
    r = client.get("/api/devices")
    assert r.status_code == 200 and r.json == [{"mac": "aa:bb:cc:dd:ee:01"}]


def test_label(client, svc):
    r = client.put("/api/devices/aa:bb:cc:dd:ee:01/label",
                   json={"label": " Living Room TV ", "device_class": "tv"})
    assert r.json == {"success": True, "label": "Living Room TV", "device_class": "tv"}
    svc.set_label.assert_called_once_with("aa:bb:cc:dd:ee:01", "Living Room TV", "tv")


def test_label_router_error_is_500(client, svc):
    svc.set_label.side_effect = RuntimeError("ssh")
    assert client.put("/api/devices/aa:bb:cc:dd:ee:01/label", json={"label": "x"}).status_code == 500


def test_reserve(client, svc):
    r = client.put("/api/devices/aa:bb:cc:dd:ee:01/reserved-ip", json={"ip": "192.168.8.50"})
    assert r.json == {"success": True, "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.50"}
    svc.reserve_ip.assert_called_once_with("aa:bb:cc:dd:ee:01", "192.168.8.50")


def test_reserve_missing_ip(client, svc):
    assert client.put("/api/devices/aa:bb:cc:dd:ee:01/reserved-ip", json={}).status_code == 400
    svc.reserve_ip.assert_not_called()


def test_reserve_invalid(client, svc):
    svc.reserve_ip.side_effect = ValueError("Invalid IPv4 address: x")
    r = client.put("/api/devices/aa:bb:cc:dd:ee:01/reserved-ip", json={"ip": "x"})
    assert r.status_code == 400 and "Invalid" in r.json["error"]


def test_release(client, svc):
    r = client.delete("/api/devices/aa:bb:cc:dd:ee:01/reserved-ip")
    assert r.json == {"success": True, "mac": "aa:bb:cc:dd:ee:01"}


def test_release_invalid_mac(client, svc):
    svc.release_ip.side_effect = ValueError("Invalid MAC address: x")
    assert client.delete("/api/devices/x/reserved-ip").status_code == 400
