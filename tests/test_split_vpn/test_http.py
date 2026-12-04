"""split_vpn blueprint over a mock service."""

from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.split_vpn.adapters.inbound.http import create_blueprint


@pytest.fixture
def svc():
    return MagicMock()


def _client(service):
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(service))
    return app.test_client()


@pytest.fixture
def client(svc):
    return _client(lambda: svc)


def test_locked():
    assert _client(lambda: None).get("/api/split-vpns").status_code == 401


def test_list_live_flag(client, svc):
    svc.get_overview.return_value = {"vpns": []}
    client.get("/api/split-vpns?live=0")
    svc.get_overview.assert_called_once_with(False)


def test_crud_and_errors(client, svc):
    svc.create.side_effect = ValueError("name is required")
    r = client.post("/api/split-vpns", json={})
    assert r.status_code == 400 and r.json["error"] == "name is required"
    svc.update.return_value = {"id": "sv_1"}
    assert client.put("/api/split-vpns/sv_1", json={"name": "W"}).json == {"id": "sv_1"}
    svc.delete.side_effect = RuntimeError("ssh")
    assert client.delete("/api/split-vpns/sv_1").status_code == 502


def test_connect_otp_optional(client, svc):
    svc.connect.return_value = {"connected": True}
    client.post("/api/split-vpns/sv_1/connect")
    svc.connect.assert_called_with("sv_1", None)
    client.post("/api/split-vpns/sv_1/connect", json={"otp": "123456"})
    svc.connect.assert_called_with("sv_1", "123456")


def test_runtime(client, svc):
    svc.runtime_status.return_value = {}
    assert client.get("/api/split-vpns/runtime").status_code == 200
    svc.install_runtime.return_value = {}
    client.post("/api/split-vpns/runtime/install", json={"type": "netextender"})
    svc.install_runtime.assert_called_once_with("netextender")
