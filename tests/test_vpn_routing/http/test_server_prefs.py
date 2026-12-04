"""Server preferences (blacklist / favourites) routes."""

from unittest.mock import patch


class TestServerPreferences:
    def test_get_preferences(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm") as mock_sm:
            mock_sm.get_config.return_value = {
                "server_blacklist": ["srv1"],
                "server_favourites": ["srv2"],
            }
            resp = client.get("/api/settings/server-preferences")
        assert resp.json["blacklist"] == ["srv1"]
        assert resp.json["favourites"] == ["srv2"]

    def test_update_preferences(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm") as mock_sm:
            mock_sm.get_config.return_value = {
                "server_blacklist": ["new"],
                "server_favourites": [],
            }
            resp = client.put("/api/settings/server-preferences", json={
                "blacklist": ["new"],
            })
        assert resp.status_code == 200

    def test_update_requires_data(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm"):
            resp = client.put("/api/settings/server-preferences", json={})
        assert resp.status_code == 400

    def test_add_to_blacklist(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm") as mock_sm:
            mock_sm.get_config.return_value = {
                "server_blacklist": [],
                "server_favourites": ["srv1"],
            }
            resp = client.post("/api/settings/server-preferences/blacklist/srv1")
        assert resp.status_code == 200
        # Should also remove from favourites
        call_kwargs = mock_sm.update_config.call_args[1]
        assert "srv1" in call_kwargs["server_blacklist"]
        assert "srv1" not in call_kwargs["server_favourites"]

    def test_remove_from_blacklist(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm") as mock_sm:
            mock_sm.get_config.return_value = {"server_blacklist": ["srv1"]}
            resp = client.delete("/api/settings/server-preferences/blacklist/srv1")
        assert resp.status_code == 200

    def test_add_to_favourites(self, client):
        with patch("modules.vpn_routing.adapters.inbound.http_server_prefs.sm") as mock_sm:
            mock_sm.get_config.return_value = {
                "server_blacklist": ["srv1"],
                "server_favourites": [],
            }
            resp = client.post("/api/settings/server-preferences/favourites/srv1")
        assert resp.status_code == 200
        # Should also remove from blacklist
        call_kwargs = mock_sm.update_config.call_args[1]
        assert "srv1" in call_kwargs["server_favourites"]
        assert "srv1" not in call_kwargs["server_blacklist"]
