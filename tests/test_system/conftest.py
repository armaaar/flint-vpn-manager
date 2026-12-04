"""System module over in-memory fakes: secrets store, module lifecycle,
router factory, a tmp log dir."""

from unittest.mock import MagicMock

import pytest
from flask import Flask

from modules.system.module import SystemModule
from shared.events import EventBus


class FakeSecrets:
    def __init__(self, master="master", setup=True):
        self.master = master
        self.setup_done = setup
        self.config = {"router_ip": "192.168.8.1"}
        self.secrets = {"proton_user": "u"}
        self.updates = []

    def is_setup(self):
        return self.setup_done

    def setup(self, **kw):
        self.setup_done = True
        self.master = kw["master_password"]
        self.config["router_ip"] = kw.get("router_ip", "192.168.8.1")

    def unlock(self, master_password):
        if not self.setup_done:
            raise FileNotFoundError("Not set up")
        if master_password != self.master:
            raise ValueError("Wrong master password")
        return dict(self.secrets)

    def update(self, master_password, **updates):
        if master_password != self.master:
            raise ValueError("Wrong master password")
        self.updates.append(updates)
        return {}

    def change_master_password(self, old_password, new_password):
        if old_password != self.master:
            raise ValueError("Wrong master password")
        self.master = new_password
        return {}

    def get_config(self):
        return dict(self.config)

    def update_config(self, **updates):
        self.config.update(updates)
        return dict(self.config)


class FakeLifecycle:
    def __init__(self):
        self.calls = []

    def unlock(self, router, secrets):
        self.calls.append(("unlock", router, secrets))

    def lock(self):
        self.calls.append(("lock",))


@pytest.fixture
def secrets():
    return FakeSecrets()


@pytest.fixture
def lifecycle():
    return FakeLifecycle()


@pytest.fixture
def routers():
    made = []

    def factory(host, key_filename):
        r = MagicMock(name=f"router@{host}")
        r.host = host
        made.append(r)
        return r
    factory.made = made
    return factory


@pytest.fixture
def events():
    return EventBus()


@pytest.fixture
def system(secrets, lifecycle, routers, events, tmp_path):
    return SystemModule(lifecycle, routers, tmp_path, proton_logged_in=lambda: True,
                        events=events, secrets=secrets, auto_unlock_secret=lambda: "master")


@pytest.fixture
def client(system):
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(system.blueprint())
    with app.test_client() as c:
        yield c


@pytest.fixture
def unlocked(client):
    assert client.post("/api/unlock", json={"master_password": "master"}).status_code == 200
    return client
