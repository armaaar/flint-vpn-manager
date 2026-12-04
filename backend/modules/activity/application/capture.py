"""Capture control: switch router-side collection on/off, report status."""

from __future__ import annotations

import threading
from typing import Optional

from modules.activity.application.collect import CollectActivity
from modules.activity.application.ports import ActivityLogSource, ActivityRepository


class CaptureControl:
    def __init__(self, source: ActivityLogSource, repo: ActivityRepository, collector: CollectActivity):
        self._source = source
        self._repo = repo
        self._collector = collector
        # enable / disable / repair each restart dnsmasq; never interleave them
        # (a repair mid-enable sees half-applied config and re-applies it)
        self._lock = threading.Lock()

    def enable(self) -> None:
        with self._lock:
            self._source.install()

    def disable(self) -> None:
        with self._lock:
            # pull what's buffered first, so switching off loses nothing
            try:
                self._collector.run()
            finally:
                self._source.uninstall()

    def repair(self) -> list[str]:
        if not self._lock.acquire(blocking=False):
            return []  # enable/disable in progress — next repair run checks again
        try:
            return self._source.repair()
        finally:
            self._lock.release()

    def status(self) -> dict:
        s = self._source.status()
        last = self._collector.last_result
        return {
            "capture_enabled": s.capture_enabled,
            "service_running": s.service_running,
            "router": {
                "spool_files": s.spool_files,
                "spool_bytes": s.spool_bytes,
                "live_log_bytes": s.live_log_bytes,
                "dropped_chunks": s.drops,
                "router_time": s.router_time.isoformat() + "Z" if s.router_time else None,
            },
            "last_collect": _iso(self._collector.last_run),
            "last_result": None if last is None else {
                "chunks": last.chunks, "dns": last.dns, "connections": last.connections,
                "skipped": last.skipped, "errors": last.errors[-5:],
                "safety_tripped": last.safety_tripped,
            },
            "store": self._repo.stats(),
        }


def _iso(dt) -> Optional[str]:
    return dt.isoformat() + "Z" if dt else None
