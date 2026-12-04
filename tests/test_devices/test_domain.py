"""Pure device-list rules."""

import pytest

from modules.devices.domain import devices as dd

NETS = [
    {"id": "lan", "zone": "lan", "subnet": "192.168.8.0/24",
     "ssids": [{"name": "Home-WiFi"}, {"name": "Home-5G"}]},
    {"id": "fvpn_iot", "zone": "fvpn_iot", "subnet": "192.168.10.0/24", "ssids": []},
    {"id": "broken", "subnet": "nope"},
]


class TestValidation:
    def test_mac_normalised(self):
        assert dd.validate_mac("AA-BB-CC-DD-EE-01") == "aa:bb:cc:dd:ee:01"

    @pytest.mark.parametrize("bad", ["", "aa:bb", "zz:bb:cc:dd:ee:01", None])
    def test_bad_mac(self, bad):
        with pytest.raises(ValueError):
            dd.validate_mac(bad)

    def test_ipv4(self):
        assert dd.validate_ipv4("192.168.8.20") == "192.168.8.20"
        with pytest.raises(ValueError):
            dd.validate_ipv4("192.168.8.300")


class TestNetworkMap:
    def test_maps_ips_to_label_and_zone(self):
        m = dd.network_map(NETS, ["192.168.8.5", "192.168.10.7", "10.0.0.1", "", "x"])
        assert m == {
            "192.168.8.5": {"label": "Home-WiFi / Home-5G", "zone": "lan"},
            "192.168.10.7": {"label": "fvpn_iot", "zone": "fvpn_iot"},
        }

    def test_no_networks(self):
        assert dd.network_map([], ["192.168.8.5"]) == {}


class TestCompose:
    def test_merges_sources(self):
        leases = [{"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.8.5", "hostname": "pc"}]
        details = {
            "aa:bb:cc:dd:ee:01": {"online": True, "alias": "Example-PC", "device_class": "computer",
                                  "rx_speed": 5, "iface": "2.4G", "online_time": 1700000000},
            "aa:bb:cc:dd:ee:02": {"online": False, "name": "printer", "ip": "192.168.10.7"},
        }
        static = [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.5"}]
        ndp = {"AA:BB:CC:DD:EE:01": ["2001:db8::5"]}
        assignments = {"aa:bb:cc:dd:ee:01": "g1", "aa:bb:cc:dd:ee:03": "g2"}
        nets = dd.network_map(NETS, ["192.168.8.5", "192.168.10.7"])

        out = {d["mac"]: d for d in dd.compose(leases, details, static, ndp, assignments, nets)}

        pc = out["aa:bb:cc:dd:ee:01"]
        assert (pc["display_name"], pc["hostname"], pc["profile_id"]) == ("Example-PC", "pc", "g1")
        assert pc["router_online"] is True and pc["rx_speed"] == 5
        assert pc["ipv6_addresses"] == ["2001:db8::5"]
        assert pc["reserved_ip"] == "192.168.8.5"
        assert pc["network"] == "Home-WiFi / Home-5G" and pc["network_zone"] == "lan"
        assert pc["last_seen"].startswith("2023-11-14")
        assert "_online_time" not in pc

        printer = out["aa:bb:cc:dd:ee:02"]
        assert (printer["hostname"], printer["ip"]) == ("printer", "192.168.10.7")
        assert printer["display_name"] == "printer" and printer["network_zone"] == "fvpn_iot"
        assert printer["profile_id"] is None and printer["last_seen"] is None

        ghost = out["aa:bb:cc:dd:ee:03"]          # assigned but never seen
        assert ghost["profile_id"] == "g2" and ghost["display_name"] == "aa:bb:cc:dd:ee:03"
        assert list(out) == sorted(out)

    def test_display_name_precedence(self):
        out = dd.compose([{"mac": "aa:bb:cc:dd:ee:01", "ip": "", "hostname": "host"}],
                         {}, [], {}, {}, {})
        assert out[0]["display_name"] == "host"
        out = dd.compose([{"mac": "aa:bb:cc:dd:ee:01", "ip": "", "hostname": ""}],
                         {}, [], {}, {}, {})
        assert out[0]["display_name"] == "aa:bb:cc:dd:ee:01"
