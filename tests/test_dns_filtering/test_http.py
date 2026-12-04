"""dns_filtering blueprint over a mock service."""

from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.dns_filtering.adapters.inbound.http import create_blueprint
from modules.dns_filtering.application.service import DownloadFailedError, NoSourcesError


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
    assert _client(lambda: None).get("/api/settings/adblock").status_code == 401


def test_get_and_put(client, svc):
    svc.get_settings.return_value = {"presets": {}}
    assert client.get("/api/settings/adblock").json == {"presets": {}}
    svc.update_settings.return_value = {"blocklist_sources": ["x"]}
    assert client.put("/api/settings/adblock", json={"blocklist_sources": ["x"]}).status_code == 200
    svc.update_settings.assert_called_once_with({"blocklist_sources": ["x"]})


@pytest.mark.parametrize("exc,status", [
    (NoSourcesError("none"), 400), (DownloadFailedError("down"), 502), (RuntimeError("x"), 500)])
def test_update_now_errors(client, svc, exc, status):
    svc.update_now.side_effect = exc
    assert client.post("/api/settings/adblock/update-now").status_code == status


def test_domains(client, svc):
    svc.search_domains.return_value = {"domains": []}
    assert client.get("/api/settings/adblock/domains?search=ads&page=2&limit=50").status_code == 200
    svc.search_domains.assert_called_once_with("ads", 2, 50)
    assert client.get("/api/settings/adblock/domains?page=x").status_code == 400
