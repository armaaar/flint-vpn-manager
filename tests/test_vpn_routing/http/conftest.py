"""VPN routing blueprints over a mock session.

``mock_registry.get_service()`` is the VPNService the routes see while
``session_unlocked`` is True (locked → None → 401).
"""

from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.vpn_routing.adapters.inbound import (
    http_assignments, http_profiles, http_proton_login, http_server_prefs,
)


def _app(reg):
    def service():
        return reg.get_service() if reg.session_unlocked else None
    app = Flask(__name__)
    app.config["TESTING"] = True
    for factory in (http_profiles, http_assignments, http_server_prefs, http_proton_login):
        app.register_blueprint(factory.create_blueprint(service))
    return app


@pytest.fixture
def mock_registry():
    reg = MagicMock()
    reg.session_unlocked = True
    reg.service = MagicMock()
    reg.get_service.return_value = reg.service
    return reg


@pytest.fixture
def client(mock_registry):
    with _app(mock_registry).test_client() as c:
        yield c


@pytest.fixture
def locked_client(mock_registry):
    mock_registry.session_unlocked = False
    with _app(mock_registry).test_client() as c:
        yield c
