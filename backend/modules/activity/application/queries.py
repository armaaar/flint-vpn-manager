"""Read side: summaries and lists per scope (network / group / device)."""

from __future__ import annotations

from typing import Optional

from modules.activity.application.ports import ActivityRepository, DeviceDirectory
from modules.activity.domain.model import Scope, TimeRange, normalize_mac

MAX_PAGE = 500


class ActivityQueries:
    def __init__(self, repo: ActivityRepository, directory: DeviceDirectory):
        self._repo = repo
        self._directory = directory

    def _labels(self) -> dict:
        names = dict(self._repo.known_device_names())
        try:
            names.update(self._directory.names())
            group_list = self._directory.groups()
            groups = {g.id: {"name": g.name, "type": g.type, "color": g.color, "icon": g.icon}
                      for g in group_list}
            # a VPN egress is labelled with the group whose tunnel it is
            egress = {g.egress: g.name for g in group_list if g.egress and g.egress.startswith("vpn:")}
            networks = {n.zone: n.name for n in self._directory.networks()}
        except Exception:
            groups, networks, egress = {}, {}, {}
        return {"devices": names, "groups": groups, "networks": networks, "egress": egress}

    def summary(self, scope: Scope, tr: TimeRange, top: int = 15) -> dict:
        data = self._repo.summary(scope, tr, tr.bucket_seconds(), max(1, min(top, 100)))
        data["labels"] = self._labels()
        data["scope"] = {"kind": scope.kind.value, "id": scope.id}
        data["range"] = {"start": tr.start.isoformat() + "Z", "end": tr.end.isoformat() + "Z",
                         "bucket_seconds": tr.bucket_seconds()}
        return data

    def dns(self, scope: Scope, tr: TimeRange, search: Optional[str] = None,
            outcome: Optional[str] = None, limit: int = 100, offset: int = 0) -> dict:
        data = self._repo.list_dns(scope, tr, search, outcome, _page(limit), max(0, offset))
        data["labels"] = self._labels()
        return data

    def connections(self, scope: Scope, tr: TimeRange, search: Optional[str] = None,
                    limit: int = 100, offset: int = 0) -> dict:
        data = self._repo.list_connections(scope, tr, search, _page(limit), max(0, offset))
        data["labels"] = self._labels()
        return data

    def domain(self, site: str, scope: Scope, tr: TimeRange) -> dict:
        site = (site or "").strip().lower().rstrip(".")
        if not site or len(site) > 253:
            raise ValueError("Invalid domain")
        data = self._repo.domain_detail(site, scope, tr)
        data["labels"] = self._labels()
        return data


def _page(limit: int) -> int:
    return max(1, min(int(limit), MAX_PAGE))


__all__ = ["ActivityQueries", "normalize_mac"]
