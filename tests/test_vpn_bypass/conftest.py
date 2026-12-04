"""HTTP fixtures: the module blueprint over a mock service."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.vpn_bypass.adapters.inbound.http import create_blueprint
from tests.router_fakes import *  # noqa: F401,F403  (router adapter fixtures)


def _app(service):
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(create_blueprint(service))
    return app


@pytest.fixture
def mock_registry():
    """``get_bypass_service()`` → the mock service behind the blueprint."""
    svc = MagicMock()
    return SimpleNamespace(get_bypass_service=lambda: svc)


@pytest.fixture
def client(mock_registry):
    with _app(mock_registry.get_bypass_service).test_client() as c:
        yield c


@pytest.fixture
def locked_client():
    with _app(lambda: None).test_client() as c:
        yield c
