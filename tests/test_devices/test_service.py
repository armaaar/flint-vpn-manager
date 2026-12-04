"""DevicesService against in-memory fakes."""

import pytest

from modules.devices.application.service import DevicesService


class FakeRouter:
    def __init__(self):
        self.leases = [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.8.5", "hostname": "pc"}]
        self.calls = []
        self.fail = set()

    def _r(self, name, value):
        self.calls.append(name)
        if name in self.fail:
            raise RuntimeError("ssh down")
        return value

    def get_dhcp_leases(self): return self._r("leases", self.leases)
    def get_client_details(self): return self._r("details", {})
    def get_static_leases(self): return self._r("static", [])
    def get_ndp_neighbors(self): return self._r("ndp", {})
    def get_arp_entries(self): return self._r("arp", [{"ip": "192.168.8.9", "mac": "aa:bb:cc:dd:ee:09"}])
    def set_static_lease(self, mac, ip, hostname=""): self.calls.append(("reserve", mac, ip))
    def remove_static_lease(self, mac): self.calls.append(("release", mac))
    def set_label(self, mac, label, device_class=""): self.calls.append(("label", mac, label, device_class))


class Clock:
    t = 0.0
    def __call__(self): return self.t


@pytest.fixture
def router():
    return FakeRouter()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def svc(router, clock):
    nets = [{"id": "lan", "subnet": "192.168.8.0/24", "ssids": [{"name": "Home-WiFi"}]}]
    return DevicesService(router, lambda: {"aa:bb:cc:dd:ee:01": "g1"}, lambda: nets, clock=clock)


def test_list_devices_composes(svc):
    [d] = svc.list_devices()
    assert (d["mac"], d["profile_id"], d["network"]) == ("aa:bb:cc:dd:ee:01", "g1", "Home-WiFi")


def test_list_is_cached_for_5s(svc, router, clock):
    svc.list_devices()
    n = router.calls.count("leases")
    clock.t = 4.9
    svc.list_devices()
    assert router.calls.count("leases") == n
    clock.t = 5.1
    svc.list_devices()
    assert router.calls.count("leases") == n + 1


def test_invalidate_forces_rebuild(svc, router):
    svc.list_devices()
    svc.invalidate()
    svc.list_devices()
    assert router.calls.count("leases") == 2


def test_failing_source_degrades_to_empty(svc, router):
    router.fail = {"details", "ndp", "static"}
    [d] = svc.list_devices()
    assert d["router_online"] is False and d["reserved_ip"] is None


def test_no_networks_skips_arp(router, clock):
    svc = DevicesService(router, lambda: {}, lambda: [], clock=clock)
    svc.list_devices()
    assert "arp" not in router.calls


def test_failing_assignments_and_networks(router, clock):
    def boom():
        raise RuntimeError("x")
    svc = DevicesService(router, boom, boom, clock=clock)
    [d] = svc.list_devices()
    assert d["profile_id"] is None and d["network"] == ""


def test_label_validates_and_invalidates(svc, router):
    svc.list_devices()
    svc.set_label("AA:BB:CC:DD:EE:01", "Example-PC", "computer")
    assert ("label", "aa:bb:cc:dd:ee:01", "Example-PC", "computer") in router.calls
    svc.list_devices()
    assert router.calls.count("leases") == 2
    with pytest.raises(ValueError):
        svc.set_label("nope", "x")


def test_reserve_and_release(svc, router):
    svc.reserve_ip("aa:bb:cc:dd:ee:01", "192.168.8.50")
    svc.release_ip("aa:bb:cc:dd:ee:01")
    assert ("reserve", "aa:bb:cc:dd:ee:01", "192.168.8.50") in router.calls
    assert ("release", "aa:bb:cc:dd:ee:01") in router.calls
    with pytest.raises(ValueError):
        svc.reserve_ip("aa:bb:cc:dd:ee:01", "999.1.1.1")
    with pytest.raises(ValueError):
        svc.release_ip("bad")


def test_raw_reads_pass_through(svc):
    assert svc.get_dhcp_leases()[0]["ip"] == "192.168.8.5"
    assert svc.get_client_details() == {}
    assert svc.get_arp_entries()[0]["mac"] == "aa:bb:cc:dd:ee:09"
