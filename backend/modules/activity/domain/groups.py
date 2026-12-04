"""Group membership over time: which group was a device in at moment T?

Traffic is attributed to the group the device was in *when it happened*,
so moving a device to another group doesn't rewrite its history.
"""

from __future__ import annotations

import bisect
from datetime import datetime
from typing import Optional


class GroupHistory:
    def __init__(self, rows: list[tuple[str, Optional[str], datetime]] = ()):
        self._times: dict[str, list[datetime]] = {}
        self._groups: dict[str, list[Optional[str]]] = {}
        for mac, group, since in sorted(rows, key=lambda r: r[2]):
            self._append(mac, group, since)

    def _append(self, mac: str, group: Optional[str], since: datetime) -> None:
        self._times.setdefault(mac, []).append(since)
        self._groups.setdefault(mac, []).append(group)

    def at(self, mac: str, ts: datetime) -> Optional[str]:
        times = self._times.get(mac)
        if not times:
            return None
        i = bisect.bisect_right(times, ts) - 1
        # before the first record: the earliest known group is the best guess
        return self._groups[mac][max(i, 0)]

    def current(self, mac: str) -> Optional[str]:
        g = self._groups.get(mac)
        return g[-1] if g else None

    def observe(self, groups: dict[str, Optional[str]], now: datetime) -> list[tuple[str, Optional[str], datetime]]:
        """Record the current assignments; returns the changes to persist."""
        changes = []
        for mac, group in groups.items():
            known = self._groups.get(mac)
            if known and known[-1] == group:
                continue
            self._append(mac, group, now)
            changes.append((mac, group, now))
        return changes
