"""Tests for RouterDevices facade (VPN assignment; discovery lives in
modules/devices — tests/test_devices/test_router_adapter.py)."""

from unittest.mock import MagicMock

import pytest

from modules.vpn_routing.adapters.outbound.router_assignments import RouterDevices


@pytest.fixture
def policy_mock():
    m = MagicMock()
    m.get_flint_vpn_rules.return_value = []
    m.from_mac_tokens.return_value = []
    return m


@pytest.fixture
def devices(uci, ipset, iproute, service_ctl, policy_mock, ssh):
    return RouterDevices(uci, ipset, iproute, service_ctl, policy_mock, ssh)


class TestGetDeviceAssignments:
    def test_maps_macs_to_rules(self, devices, policy_mock):
        policy_mock.get_flint_vpn_rules.return_value = [
            {"rule_name": "fvpn_rule_9001", "from_mac": "AA:BB:CC:DD:EE:FF 11:22:33:44:55:66"},
            {"rule_name": "fvpn_rule_9002", "from_mac": "77:88:99:00:11:22"},
        ]
        assigns = devices.get_device_assignments()
        assert assigns["aa:bb:cc:dd:ee:ff"] == "fvpn_rule_9001"
        assert assigns["11:22:33:44:55:66"] == "fvpn_rule_9001"
        assert assigns["77:88:99:00:11:22"] == "fvpn_rule_9002"

    def test_handles_list_format_from_mac(self, devices, policy_mock):
        policy_mock.get_flint_vpn_rules.return_value = [
            {"rule_name": "fvpn_rule_9001", "from_mac": ["AA:BB:CC:DD:EE:FF"]},
        ]
        assigns = devices.get_device_assignments()
        assert assigns["aa:bb:cc:dd:ee:ff"] == "fvpn_rule_9001"


class TestSetDeviceVpn:
    def test_adds_mac_to_rule(self, devices, uci, ipset, policy_mock):
        policy_mock.from_mac_tokens.return_value = []
        uci.get.return_value = "src_mac_100"
        devices.set_device_vpn("AA:BB:CC:DD:EE:FF", "fvpn_rule_9001")
        uci.add_list.assert_called_once()
        ipset.add.assert_called_once_with("src_mac_100", "aa:bb:cc:dd:ee:ff")

    def test_skips_duplicate(self, devices, uci, ipset, policy_mock):
        policy_mock.from_mac_tokens.return_value = ["aa:bb:cc:dd:ee:ff"]
        devices.set_device_vpn("AA:BB:CC:DD:EE:FF", "fvpn_rule_9001")
        uci.add_list.assert_not_called()
        ipset.add.assert_not_called()


class TestRemoveDeviceFromVpn:
    def test_removes_mac_case_insensitively(self, devices, uci, ipset, policy_mock):
        policy_mock.from_mac_tokens.return_value = ["AA:BB:CC:DD:EE:FF"]
        uci.get.return_value = "src_mac_100"
        devices.remove_device_from_vpn("aa:bb:cc:dd:ee:ff", "fvpn_rule_9001")
        # Uses exact stored case for del_list
        uci.del_list.assert_called_once_with(
            "route_policy.fvpn_rule_9001.from_mac", "AA:BB:CC:DD:EE:FF"
        )
        # Removes both cases from ipset
        assert ipset.remove.call_count == 2

    def test_noop_when_mac_not_found(self, devices, uci, policy_mock):
        policy_mock.from_mac_tokens.return_value = []
        devices.remove_device_from_vpn("aa:bb:cc:dd:ee:ff", "fvpn_rule_9001")
        uci.del_list.assert_not_called()


class TestRemoveDeviceFromAllVpn:
    def test_removes_from_all_rules_and_ipsets(self, devices, uci, ipset, policy_mock, ssh):
        policy_mock.get_flint_vpn_rules.return_value = [
            {"rule_name": "fvpn_rule_9001"},
            {"rule_name": "fvpn_rule_9002"},
        ]
        policy_mock.from_mac_tokens.side_effect = [
            ["AA:BB:CC:DD:EE:FF"],
            [],
        ]
        uci.get.return_value = "src_mac_100"
        ipset.list_names.return_value = ["src_mac_200"]
        devices.remove_device_from_all_vpn("aa:bb:cc:dd:ee:ff")
        uci.del_list.assert_called_once()
        uci.commit.assert_called_once_with("route_policy")
        # Also removes from proton-wg ipsets
        assert ssh.exec.call_count >= 1


class TestSyncKernelDnsMarks:
    def test_rebuilds_lists_from_route_policy_and_clears_first(self):
        from unittest.mock import MagicMock
        from modules.vpn_routing.adapters.outbound.router_assignments import RouterDevices
        cmd = RouterDevices.SYNC_DNS_MARKS_CMD
        assert "route_policy.$r.from_mac" in cmd
        # zero-byte writes are no-ops in dns_mark: must clear with echo '' first
        assert cmd.index("echo '' > /proc/dns_mark/rule$T/macs") < cmd.index('echo "$M" > /proc/dns_mark/rule$T/macs')
        assert "/proc/dns_mark/clear" not in cmd   # would wipe GL's own rules

    def test_assign_device_triggers_dns_mark_sync(self):
        from unittest.mock import MagicMock, patch
        from modules.vpn_routing.application.assignment_service import AssignmentService
        import inspect
        src = inspect.getsource(AssignmentService.assign_device)
        assert "sync_kernel_dns_marks()" in src
