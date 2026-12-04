"""In-memory fakes of the activity ports."""

from datetime import datetime

from modules.activity.application.ports import (
    Classification, GroupInfo, NetworkInfo, SpoolStatus,
)
from modules.activity.domain.model import ChunkId


class FakeSource:
    def __init__(self, chunks=None):
        self.chunks: dict[str, str] = dict(chunks or {})
        self.acked: list[str] = []
        self.installed = False
        self.uninstalled = False
        self.fail_fetch: set[str] = set()
        self.live_log_bytes = 0
        self.service_running = True

    def install(self):
        self.installed = True

    def uninstall(self):
        self.uninstalled = True

    def repair(self):
        return []

    def status(self):
        return SpoolStatus(True, self.service_running, len(self.chunks), 0,
                           self.live_log_bytes, 0, datetime(2026, 12, 4, 12, 0))

    def list_chunks(self):
        return sorted((ChunkId.parse(k) for k in self.chunks), key=lambda c: (c.boot, c.seq))

    def fetch(self, cid):
        if str(cid) in self.fail_fetch:
            raise RuntimeError("ssh dropped")
        return self.chunks[str(cid)]

    def ack(self, cid):
        self.acked.append(str(cid))
        self.chunks.pop(str(cid), None)


class FakeDirectory:
    def __init__(self, groups=None):
        self._groups = groups if groups is not None else {
            "aa:bb:cc:dd:ee:01": "g-vpn", "aa:bb:cc:dd:ee:02": "g-direct"}

    def current_groups(self):
        return dict(self._groups)

    def names(self):
        return {"aa:bb:cc:dd:ee:01": "Example-PC"}

    def groups(self):
        return [GroupInfo("g-vpn", "Work VPN", "vpn", "vpn:wgclient1"),
                GroupInfo("g-direct", "Direct", "no_vpn", "wan")]

    def networks(self):
        return [NetworkInfo("lan", "Main LAN", ("192.168.8.0/24", "2001:db8::/64"))]


class FakeSites:
    def site_of(self, domain):
        parts = domain.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else domain


class FakeClassifier:
    def __init__(self):
        self.refreshed = 0

    def classify(self, site):
        return Classification("ads" if "ads" in site or site == "example.net" else "web",
                              "Example App", "fake")

    def refresh(self):
        self.refreshed += 1
        return True


class FakeGeo:
    def available(self):
        return True

    def lookup(self, ip):
        from modules.activity.application.ports import Geo
        return Geo("NL", "Amsterdam", 64500, "Example Org")

    def refresh(self):
        return True
