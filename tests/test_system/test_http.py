"""System HTTP API over real services + fakes."""

import pytest

from shared.events import SettingsChanged


class TestStatus:
    def test_setup_needed(self, client, secrets):
        secrets.setup_done = False
        assert client.get("/api/status").json == {"status": "setup-needed"}

    def test_locked(self, client):
        assert client.get("/api/status").json == {"status": "locked"}

    def test_unlocked(self, unlocked):
        assert unlocked.get("/api/status").json == {"status": "unlocked", "proton_logged_in": True}


class TestSetup:
    def test_successful_setup(self, client, secrets):
        secrets.setup_done = False
        r = client.post("/api/setup", json={"proton_user": "u", "proton_pass": "p",
                                            "router_pass": "r", "master_password": "m",
                                            "router_ip": "192.168.8.1"})
        assert r.json == {"success": True} and secrets.master == "m"

    def test_missing_fields(self, client):
        r = client.post("/api/setup", json={"proton_user": "u"})
        assert r.status_code == 400 and "Missing fields" in r.json["error"]


class TestUnlockLock:
    def test_missing_password(self, client):
        assert client.post("/api/unlock", json={}).status_code == 400

    def test_wrong_password(self, client, lifecycle):
        r = client.post("/api/unlock", json={"master_password": "nope"})
        assert r.status_code == 401 and lifecycle.calls == []

    def test_unlock_starts_every_module_with_the_router(self, client, lifecycle, routers):
        assert client.post("/api/unlock", json={"master_password": "master"}).json == {"success": True}
        [(what, router, secrets)] = lifecycle.calls
        assert what == "unlock" and router is routers.made[0] and secrets == {"proton_user": "u"}
        assert router.host == "192.168.8.1"

    def test_lock(self, unlocked, lifecycle):
        assert unlocked.post("/api/lock").json == {"success": True}
        assert lifecycle.calls[-1] == ("lock",)
        assert unlocked.get("/api/status").json["status"] == "locked"

    @pytest.mark.parametrize("method,url", [
        ("get", "/api/settings"), ("put", "/api/settings"),
        ("put", "/api/settings/credentials"), ("put", "/api/settings/master-password"),
        ("get", "/api/logs"), ("get", "/api/logs/app.log"), ("delete", "/api/logs/app.log"),
    ])
    def test_locked_endpoints_return_401(self, client, method, url):
        assert getattr(client, method)(url, json={}).status_code == 401


class TestSettings:
    def test_get(self, unlocked):
        assert unlocked.get("/api/settings").json["router_ip"] == "192.168.8.1"

    def test_update_publishes_changes(self, unlocked, events):
        seen = []
        events.subscribe(SettingsChanged, seen.append)
        r = unlocked.put("/api/settings", json={"alternative_routing": False})
        assert r.json["alternative_routing"] is False
        assert seen == [SettingsChanged({"alternative_routing": False})]

    def test_router_ip_change_restarts_session(self, unlocked, lifecycle, routers):
        unlocked.put("/api/settings", json={"router_ip": "192.168.9.1"})
        assert [c[0] for c in lifecycle.calls] == ["unlock", "lock", "unlock"]
        old, new = routers.made
        old.disconnect.assert_called_once()
        assert lifecycle.calls[-1][1] is new and new.host == "192.168.9.1"
        assert lifecycle.calls[-1][2] == {"proton_user": "u"}   # cached secrets

    def test_update_credentials(self, unlocked, secrets):
        r = unlocked.put("/api/settings/credentials",
                         json={"master_password": "master", "proton_user": "v"})
        assert r.json == {"success": True} and secrets.updates == [{"proton_user": "v"}]

    def test_credentials_need_master_password(self, unlocked):
        r = unlocked.put("/api/settings/credentials", json={"proton_user": "v"})
        assert r.status_code == 400

    def test_change_master_password(self, unlocked, secrets):
        r = unlocked.put("/api/settings/master-password",
                         json={"old_password": "master", "new_password": "longer"})
        assert r.json == {"success": True} and secrets.master == "longer"

    @pytest.mark.parametrize("body", [
        {"old_password": "master"},                              # missing new
        {"old_password": "master", "new_password": "abc"},       # too short
        {"old_password": "wrong", "new_password": "longer"},     # wrong old
    ])
    def test_change_master_password_rejected(self, unlocked, body):
        assert unlocked.put("/api/settings/master-password", json=body).status_code == 400


class TestLogs:
    def test_lists_reads_and_clears(self, unlocked, tmp_path):
        (tmp_path / "app.log").write_text("a\nb\nc\n")
        (tmp_path / "notes.txt").write_text("x")
        assert [l["name"] for l in unlocked.get("/api/logs").json] == ["app.log"]
        r = unlocked.get("/api/logs/app.log?lines=2")
        assert r.json == {"name": "app.log", "total_lines": 3, "lines": ["b", "c"]}
        assert unlocked.delete("/api/logs/app.log").json == {"success": True}
        assert (tmp_path / "app.log").read_text() == ""

    def test_not_found(self, unlocked):
        assert unlocked.get("/api/logs/missing.log").status_code == 404

    @pytest.mark.parametrize("name", ["..%2Fsecrets.log", "notes.txt"])
    def test_bad_names_rejected(self, unlocked, name):
        assert unlocked.get(f"/api/logs/{name}").status_code in (400, 404)
        assert unlocked.delete("/api/logs/notes.txt").status_code == 400

    def test_clear_missing_is_ok(self, unlocked):
        assert unlocked.delete("/api/logs/gone.log").json == {"success": True}
