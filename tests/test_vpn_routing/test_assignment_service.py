"""Tests for AssignmentService — device assignment, listing, and caching."""

from unittest.mock import MagicMock, patch

import pytest

from consts import PROFILE_TYPE_VPN, PROFILE_TYPE_NO_VPN, PROTO_WIREGUARD
from modules.vpn_routing.application.assignment_service import AssignmentService


def _make_service(router=None):
    if router is None:
        router = MagicMock()
        router.policy.get_flint_vpn_rules.return_value = []
        router.devices.get_device_assignments.return_value = {}
        router.devices.get_dhcp_leases.return_value = []
        router.devices.get_client_details.return_value = {}
    ipset = MagicMock()
    ipset.list_members.return_value = []
    return AssignmentService(router, ipset)


class TestResolveAssignments:
    def test_maps_vpn_devices(self):
        svc = _make_service()
        svc._router.policy.get_flint_vpn_rules.return_value = [
            {"rule_name": "fvpn_rule_9001", "via_type": "wireguard", "peer_id": "9001"},
        ]
        svc._router.devices.get_device_assignments.return_value = {
            "aa:bb:cc:dd:ee:ff": "fvpn_rule_9001",
        }
        store_data = {
            "profiles": [{
                "id": "p1", "type": PROFILE_TYPE_VPN,
                "router_info": {"rule_name": "fvpn_rule_9001", "vpn_protocol": "wireguard", "peer_id": "peer_9001"},
            }],
            "device_assignments": {},
        }
        result = svc.resolve_assignments(store_data)
        assert result["aa:bb:cc:dd:ee:ff"] == "p1"

    def test_maps_non_vpn_devices(self):
        svc = _make_service()
        store_data = {
            "profiles": [{"id": "p2", "type": PROFILE_TYPE_NO_VPN}],
            "device_assignments": {"aa:bb:cc:dd:ee:ff": "p2"},
        }
        result = svc.resolve_assignments(store_data)
        assert result["aa:bb:cc:dd:ee:ff"] == "p2"

    def test_ignores_none_assignments(self):
        svc = _make_service()
        store_data = {
            "profiles": [{"id": "p2", "type": PROFILE_TYPE_NO_VPN}],
            "device_assignments": {"aa:bb:cc:dd:ee:ff": None},
        }
        result = svc.resolve_assignments(store_data)
        assert "aa:bb:cc:dd:ee:ff" not in result

    def test_empty_data(self):
        svc = _make_service()
        result = svc.resolve_assignments({"profiles": [], "device_assignments": {}})
        assert result == {}


class TestAssignDevice:
    def test_assigns_to_non_vpn(self):
        svc = _make_service()
        with patch("modules.vpn_routing.application.assignment_service.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            mock_ps.load.return_value = {"profiles": [], "device_assignments": {}}
            mock_ps.get_profile.return_value = {"id": "p1", "name": "Free", "type": PROFILE_TYPE_NO_VPN}
            svc.assign_device("aa:bb:cc:dd:ee:ff", "p1")
        mock_ps.assign_device.assert_called_once_with("aa:bb:cc:dd:ee:ff", "p1")

    def test_unassign_writes_sticky_none(self):
        svc = _make_service()
        with patch("modules.vpn_routing.application.assignment_service.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            mock_ps.load.return_value = {"profiles": [], "device_assignments": {}}
            mock_ps.get_profile.return_value = None
            svc.assign_device("aa:bb:cc:dd:ee:ff", None)
        mock_ps.assign_device.assert_called_once_with("aa:bb:cc:dd:ee:ff", None)

    def test_rebuild_proton_wg_mangle_called_after_assign(self):
        """assign_device must trigger rebuild_mangle_rules so that
        /proc/dns_mark/rule<id>/macs is re-synced with the current .macs files.

        Without this, a device unassigned from a proton-wg group keeps having
        its DNS queries marked through that tunnel — see proton-wg-internals.md
        ("dns_mark.ko procfs gotcha") for the empirical cause.
        """
        svc = _make_service()
        with patch("modules.vpn_routing.application.assignment_service.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            mock_ps.load.return_value = {"profiles": [], "device_assignments": {}}
            mock_ps.get_profile.return_value = None
            svc.assign_device("aa:bb:cc:dd:ee:ff", None)
        svc._router.proton_wg.rebuild_mangle_rules.assert_called_once()

    def test_rebuild_failure_does_not_break_assign(self):
        """A router-side rebuild failure is logged and swallowed — the user's
        assignment is already persisted (ipset, .macs, local store) and
        dns_mark drift will self-heal on the next firewall reload.
        """
        svc = _make_service()
        svc._router.proton_wg.rebuild_mangle_rules.side_effect = RuntimeError("ssh down")
        with patch("modules.vpn_routing.application.assignment_service.ps") as mock_ps:
            mock_ps.validate_mac.return_value = "aa:bb:cc:dd:ee:ff"
            mock_ps.load.return_value = {"profiles": [], "device_assignments": {}}
            mock_ps.get_profile.return_value = None
            # Must NOT raise — assignment is logically complete by this point
            svc.assign_device("aa:bb:cc:dd:ee:ff", None)
        svc._router.proton_wg.rebuild_mangle_rules.assert_called_once()
