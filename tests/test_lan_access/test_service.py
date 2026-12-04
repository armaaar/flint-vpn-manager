"""LanAccessService against a real ConfigStore (tmp file) and fake ports."""

from unittest.mock import MagicMock

import pytest

from modules.lan_access.adapters.outbound.config_store import ConfigLanStore
from modules.lan_access.application.service import LanAccessService
from shared.persistence.config_store import ConfigStore


def _networks():
    return [
        {"id": "lan", "zone": "lan", "ssids": [{"name": "Main", "iface": "rax0", "band": "5G", "section": "wifi5g"}],
         "bridge": "br-lan", "subnet": "192.168.8.0/24", "isolation": False, "enabled": True, "device_count": 2},
        {"id": "guest", "zone": "guest", "ssids": [{"name": "Guest", "iface": "rax1", "band": "5G", "section": "guest5g"}],
         "bridge": "br-guest", "subnet": "192.168.9.0/24", "isolation": True, "enabled": True, "device_count": 1},
    ]


def _iot():
    return {"id": "fvpn_iot", "zone": "fvpn_iot", "subnet": "192.168.10.0/24",
            "ssids": [{"section": "fvpn_iot_ra1"}], "bridge": "br-fvpn_iot", "enabled": True}


@pytest.fixture
def cfg(tmp_path):
    return ConfigStore(tmp_path / "config.json", defaults={"router_ip": "192.168.8.1"})


@pytest.fixture
def router():
    r = MagicMock()
    r.get_networks.return_value = _networks()
    r.get_zone_forwardings.return_value = []
    return r


@pytest.fixture
def devices():
    d = MagicMock()
    d.get_dhcp_leases.return_value = [
        {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.101", "hostname": "phone"},
        {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.8.102", "hostname": "laptop"},
        {"mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.9.50", "hostname": "bulb"},
    ]
    d.get_client_details.return_value = {
        "aa:bb:cc:dd:ee:01": {"name": "phone", "alias": "Phone", "online": True, "iface": "5G"},
        "aa:bb:cc:dd:ee:03": {"name": "bulb", "alias": "Smart Bulb", "online": True, "iface": "2.4G"},
    }
    d.get_arp_entries.return_value = []
    return d


@pytest.fixture
def mdns():
    return MagicMock()


@pytest.fixture
def changed():
    return MagicMock()


@pytest.fixture
def make(cfg, router, devices, mdns, changed):
    def _make(la=None):
        if la is not None:
            cfg.update(lan_access=la)
        return LanAccessService(router, ConfigLanStore(lambda: cfg), devices, mdns,
                                on_networks_changed=changed)
    return _make


def _la(cfg):
    return cfg.get().get("lan_access", {})


class TestOverview:
    def test_networks_rules_exceptions(self, make, router):
        router.get_zone_forwardings.return_value = [{"src": "lan", "dest": "guest", "section": "@forwarding[1]"}]
        out = make({"exceptions": [{"id": "exc_1"}]}).get_lan_overview()
        assert len(out["networks"]) == 2
        rules = {(r["src_zone"], r["dest_zone"]): r["allowed"] for r in out["access_rules"]}
        assert rules == {("lan", "guest"): True, ("guest", "lan"): False}
        assert out["exceptions"] == [{"id": "exc_1"}]


class TestNetworkDevices:
    def test_filters_by_subnet(self, make):
        devices = make().get_network_devices("lan")
        assert [d["ip"] for d in devices] == ["192.168.8.101", "192.168.8.102"]
        assert devices[0]["display_name"] == "Phone"
        assert devices[1]["display_name"] == "laptop"

    def test_guest_subnet(self, make):
        assert [d["ip"] for d in make().get_network_devices("guest")] == ["192.168.9.50"]

    def test_arp_supplements_static_devices(self, make, devices):
        devices.get_arp_entries.return_value = [
            {"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.8.101", "reachable": True},  # dup of a lease
            {"mac": "aa:bb:cc:dd:ee:09", "ip": "192.168.8.200", "reachable": True},
            {"mac": "aa:bb:cc:dd:ee:0a", "ip": "192.168.9.9", "reachable": True},
        ]
        devices_ = make().get_network_devices("lan")
        assert [d["mac"] for d in devices_] == ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:09"]
        assert devices_[2]["online"] is True and devices_[2]["hostname"] == ""

    def test_unknown_zone_returns_empty(self, make):
        assert make().get_network_devices("nonexistent") == []


class TestAccessRules:
    def test_sets_forwardings_and_saves_intent(self, make, router, cfg):
        rules = [
            {"src_zone": "lan", "dest_zone": "guest", "allowed": True},
            {"src_zone": "guest", "dest_zone": "lan", "allowed": False},
            {"src_zone": "lan", "dest_zone": "lan", "allowed": True},  # ignored
        ]
        assert make().update_access_rules(rules)["success"]
        router.set_zone_forwarding.assert_any_call("lan", "guest", True)
        router.set_zone_forwarding.assert_any_call("guest", "lan", False)
        assert router.set_zone_forwarding.call_count == 2
        assert _la(cfg)["rules"] == rules

    def test_router_failure_is_not_fatal(self, make, router, cfg):
        router.set_zone_forwarding.side_effect = RuntimeError("ssh")
        assert make().update_access_rules([{"src_zone": "lan", "dest_zone": "guest", "allowed": True}])["success"]


class TestIsolationAndIpv6:
    def test_isolation_toggles_all_ssids(self, make, router):
        assert make().set_isolation("guest", False)["success"]
        router.set_wifi_isolation.assert_called_once_with(["guest5g"], False)

    def test_isolation_unknown_zone_raises(self, make):
        with pytest.raises(ValueError, match="not found"):
            make().set_isolation("nonexistent", True)

    def test_ipv6(self, make, router):
        assert make().set_ipv6("lan", True)["ipv6_enabled"] is True
        router.set_ipv6.assert_called_once_with("lan", True)
        with pytest.raises(ValueError, match="not found"):
            make().set_ipv6("nope", True)

    def test_ipv6_all_only_touches_changed_and_survives_failures(self, make, router):
        nets = _networks()
        nets[0]["ipv6_enabled"] = True
        router.get_networks.return_value = nets
        router.set_ipv6.side_effect = RuntimeError("boom")
        make().set_ipv6_all(True)  # no raise
        router.set_ipv6.assert_called_once_with("guest", True)


class TestExceptions:
    def test_add_persists_and_applies(self, make, router, cfg):
        out = make({"exceptions": []}).add_exception(
            {"from_ip": "192.168.8.101", "to_ip": "192.168.9.50", "direction": "both"})
        exc = out["exception"]
        assert exc["id"].startswith("exc_") and exc["from_ip"] == "192.168.8.101"
        assert _la(cfg)["exceptions"] == [exc]
        router.apply_device_exceptions.assert_called_once_with([exc])

    def test_add_without_ip_raises_and_saves_nothing(self, make, cfg, router):
        with pytest.raises(ValueError, match="required"):
            make().add_exception({"from_ip": "", "to_ip": "", "direction": "both"})
        assert "lan_access" not in cfg.get()
        router.apply_device_exceptions.assert_not_called()

    def test_same_network_rejected(self, make):
        with pytest.raises(ValueError, match="different networks"):
            make().add_exception({"from_ip": "192.168.8.10", "to_ip": "192.168.8.0/24"})

    def test_remove(self, make, router, cfg):
        existing = [{"id": "exc_123", "from_ip": "192.0.2.1", "to_ip": "192.0.2.2", "direction": "both"},
                    {"id": "exc_456", "from_ip": "192.0.2.3", "to_ip": "192.0.2.4", "direction": "both"}]
        assert make({"exceptions": existing}).remove_exception("exc_123")["success"]
        assert [e["id"] for e in _la(cfg)["exceptions"]] == ["exc_456"]
        router.apply_device_exceptions.assert_called_once_with([existing[1]])


class TestCreateNetwork:
    def test_creates_and_refreshes_routing(self, make, router, mdns, changed):
        """Subnet list grew — the priority-50 ip-rule override must be
        refreshed with the existing exceptions (never an empty list, which
        would wipe them)."""
        existing = [{"id": "exc_1", "from_ip": "192.0.2.1", "to_ip": "192.0.2.2", "direction": "both"}]
        out = make({"exceptions": existing}).create_network(
            {"name": "My IoT!", "password": "test-pwd-12", "isolation": True})
        assert out == {"success": True, "zone_id": "fvpn_my_iot"}
        router.create_network.assert_called_once_with("my_iot", "My IoT!", "test-pwd-12", "192.168.10.1", True)
        router.apply_device_exceptions.assert_called_once_with(existing)
        router.sync_vpn_source_ifs.assert_called_once_with(["fvpn_my_iot"])
        mdns.setup_mdns_for_networks.assert_called_once()
        changed.assert_called_once()

    def test_unique_zone_id_and_next_subnet(self, make, router):
        router.get_networks.return_value = _networks() + [_iot()]
        out = make().create_network({"name": "iot", "password": "test-pwd-12"})
        assert out["zone_id"] == "fvpn_iot1"
        assert router.create_network.call_args[0][3] == "192.168.11.1"

    @pytest.mark.parametrize("data,msg", [
        ({"name": "", "password": "test-pwd-12"}, "name is required"),
        ({"name": "x", "password": "short"}, "at least 8"),
        ({"name": "!!!", "password": "test-pwd-12"}, "alphanumeric"),
    ])
    def test_validation(self, make, router, data, msg):
        with pytest.raises(ValueError, match=msg):
            make().create_network(data)
        router.create_network.assert_not_called()


class TestUpdateNetwork:
    def test_enable_toggle_refreshes_lan_routing(self, make, router, changed):
        """Disabling a network drops its subnet from the active list, so the
        priority-50 override must be refreshed."""
        router.get_networks.return_value = [_iot()]
        make({"exceptions": []}).update_network("fvpn_iot", {"enabled": False})
        router.enable_network.assert_called_once_with(["fvpn_iot_ra1"], "fvpn_iot", False)
        router.apply_device_exceptions.assert_called_once_with([])
        changed.assert_called_once()

    def test_wireless_settings_only_known_keys(self, make, router, changed):
        make().update_network("guest", {"ssids": [
            {"section": "guest5g", "ssid": "New", "bogus": 1}, {"section": "", "ssid": "x"}]})
        router.update_network_wireless.assert_called_once_with("guest5g", {"ssid": "New"})
        router.apply_device_exceptions.assert_not_called()
        changed.assert_not_called()

    def test_unknown_raises(self, make):
        with pytest.raises(ValueError, match="not found"):
            make().update_network("nope", {"enabled": True})


class TestDeleteNetwork:
    def test_passes_zone_id_refreshes_routing(self, make, router, changed):
        assert make({"rules": [], "exceptions": []}).delete_network("fvpn_iot")["success"]
        router.delete_network.assert_called_once_with("fvpn_iot")
        router.apply_device_exceptions.assert_called_once_with([])
        changed.assert_called_once()

    def test_cleans_rules_referencing_zone(self, make, cfg):
        rules = [
            {"src_zone": "fvpn_iot", "dest_zone": "lan", "allowed": False},
            {"src_zone": "lan", "dest_zone": "fvpn_iot", "allowed": True},
            {"src_zone": "lan", "dest_zone": "guest", "allowed": True},
        ]
        make({"rules": rules, "exceptions": []}).delete_network("fvpn_iot")
        assert _la(cfg)["rules"] == [rules[2]]

    def test_cleans_exceptions_in_deleted_subnet(self, make, router, cfg):
        router.get_networks.return_value = [_iot()] + _networks()
        exceptions = [
            {"id": "exc_1", "from_ip": "192.168.8.10", "to_ip": "192.168.10.50", "direction": "both"},
            {"id": "exc_2", "from_ip": "192.168.10.0/24", "to_ip": "192.168.9.5", "direction": "both"},
            {"id": "exc_3", "from_ip": "192.168.8.10", "to_ip": "192.168.9.5", "direction": "both"},
        ]
        make({"rules": [], "exceptions": exceptions}).delete_network("fvpn_iot")
        assert [e["id"] for e in _la(cfg)["exceptions"]] == ["exc_3"]

    def test_excludes_deleted_from_vpn_sources(self, make, router):
        router.get_networks.return_value = _networks() + [_iot(), {**_iot(), "id": "fvpn_cam"}]
        make().delete_network("fvpn_iot")
        router.sync_vpn_source_ifs.assert_called_once_with(["fvpn_cam"])


class TestReapplyAll:
    def test_applies_unconditionally_with_no_exceptions(self, make, router, mdns, cfg):
        """The LAN-destined ip-rule override (priority 50) is applied even
        with zero exceptions — gating it resurrected the ChromeCast incident
        on every reboot of a clean install."""
        make().reapply_all()
        router.apply_device_exceptions.assert_called_once_with([])
        mdns.setup_mdns_for_networks.assert_called_once()
        router.sync_vpn_source_ifs.assert_called_once()
        assert "lan_access" not in cfg.get()  # nothing to prune → no write

    def test_keeps_subnet_form_exceptions(self, make, router, cfg):
        """Regression: a CIDR ``from_ip`` ("entire LAN ↔ printer") was pruned
        on every unlock because IPv4Address() rejects "/"."""
        router.get_networks.return_value = _networks() + [_iot()]
        existing = [{"id": "exc_subnet", "from_ip": "192.168.8.0/24",
                     "to_ip": "192.168.10.225", "direction": "both"}]
        make({"exceptions": existing}).reapply_all()
        router.apply_device_exceptions.assert_called_once_with(existing)
        assert _la(cfg)["exceptions"] == existing

    def test_prunes_stale_exceptions_and_rules(self, make, router, cfg):
        """After a router swap: exceptions outside every subnet and rules
        naming unknown zones are dropped and saved."""
        la = {
            "exceptions": [
                {"id": "keep", "from_ip": "192.168.8.10", "to_ip": "192.168.9.5"},
                {"id": "gone", "from_ip": "10.0.0.5", "to_ip": "192.168.9.5"},
            ],
            "rules": [
                {"src_zone": "lan", "dest_zone": "guest", "allowed": True},
                {"src_zone": "lan", "dest_zone": "fvpn_old", "allowed": True},
            ],
        }
        make(la).reapply_all()
        saved = _la(cfg)
        assert [e["id"] for e in saved["exceptions"]] == ["keep"]
        assert saved["rules"] == [la["rules"][0]]
        router.apply_device_exceptions.assert_called_once_with([la["exceptions"][0]])

    def test_router_unreachable_prunes_nothing(self, make, router, cfg):
        router.get_networks.side_effect = RuntimeError("ssh")
        la = {"exceptions": [{"id": "e", "from_ip": "192.168.8.10", "to_ip": "192.168.9.5"}]}
        make(la).reapply_all()
        assert _la(cfg) == la
