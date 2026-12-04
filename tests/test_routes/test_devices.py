"""Tests for the legacy device-assignment route (list/label/IP: tests/test_devices)."""

from unittest.mock import patch


from modules.vpn_routing.application.vpn_service import NotFoundError


class TestAssignDevice:
    def test_assigns_device(self, client, mock_registry):
        with patch("modules.vpn_routing.adapters.inbound.http_assignments.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            resp = client.put("/api/devices/aa:bb:cc:dd:ee:ff/profile", json={
                "profile_id": "p1",
            })
        assert resp.status_code == 200

    def test_invalid_mac(self, client, mock_registry):
        with patch("modules.vpn_routing.adapters.inbound.http_assignments.ps") as mock_ps:
            mock_ps.validate_mac.side_effect = ValueError("bad mac")
            resp = client.put("/api/devices/invalid/profile", json={
                "profile_id": "p1",
            })
        assert resp.status_code == 400

    def test_profile_not_found(self, client, mock_registry):
        with patch("modules.vpn_routing.adapters.inbound.http_assignments.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            mock_registry.get_service.return_value.assign_device.side_effect = (
                NotFoundError("x")
            )
            resp = client.put("/api/devices/aa:bb:cc:dd:ee:ff/profile", json={
                "profile_id": "nonexistent",
            })
        assert resp.status_code == 404

    def test_unassign_device(self, client, mock_registry):
        with patch("modules.vpn_routing.adapters.inbound.http_assignments.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            resp = client.put("/api/devices/aa:bb:cc:dd:ee:ff/profile", json={
                "profile_id": None,
            })
        assert resp.status_code == 200
