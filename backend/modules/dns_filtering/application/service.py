"""DNS filtering use cases: blocklist settings, download/merge/upload, the
daily refresh, and syncing which dnsmasq instances load the list."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Callable, Optional

from modules.dns_filtering.application.ports import (
    BlocklistFetcher, BlocklistRouter, FilterStore, FilterTargets,
)
from modules.dns_filtering.domain import blocklist as bl

log = logging.getLogger("flintvpn")


class NoSourcesError(ValueError):
    pass


class DownloadFailedError(RuntimeError):
    pass


class DnsFilteringService:
    def __init__(self, router: BlocklistRouter, store: FilterStore,
                 fetch: BlocklistFetcher, targets: FilterTargets,
                 now: Callable[[], datetime] = datetime.now):
        self._router = router
        self._store = store
        self._fetch = fetch
        self._targets = targets
        self._now = now
        # Date (YYYY-MM-DD) of the last daily refresh check. Seeded from the
        # saved ``last_updated`` so a restart the same day skips the download.
        last = (self._store.read().get("last_updated") or "")[:10]
        self._checked_on: Optional[str] = last if last == self._today() else None

    # ── Settings ─────────────────────────────────────────────────────────

    def get_settings(self) -> dict:
        section = self._store.read()
        if "blocklist_url" in section and "blocklist_sources" not in section:
            section = self._store.mutate(bl.migrate_legacy)
        return {**section, "presets": bl.PRESETS}

    def update_settings(self, data: dict) -> dict:
        def edit(s):
            if "blocklist_sources" in data:
                s["blocklist_sources"] = data["blocklist_sources"]
            if "custom_domains" in data:
                s["custom_domains"] = bl.clean_custom(data["custom_domains"])
            s.pop("blocklist_url", None)
        return self._store.mutate(edit)

    def search_domains(self, search: str, page: int, limit: int) -> dict:
        page, limit = max(page, 1), max(min(limit, 500), 1)
        start = (page - 1) * limit
        try:
            total, domains = self._router.search_domains(search.strip().lower(), start, limit)
        except Exception as e:
            log.error(f"Failed to read blocked domains: {e}")
            return {"domains": [], "total": 0, "page": 1, "has_more": False}
        return {"domains": domains, "total": total, "page": page, "limit": limit,
                "has_more": start + limit < total}

    # ── Blocklist ────────────────────────────────────────────────────────

    def build_blocklist(self) -> tuple[Optional[str], int, list[str]]:
        """Download every source, merge with custom domains.
        (content, domain count, failed sources); content None if empty."""
        s = self._store.read()
        sources = s.get("blocklist_sources", [])
        custom = s.get("custom_domains", [])
        if not sources and not custom:
            return None, 0, []
        domains = set(bl.clean_custom(custom))
        failed = []
        for source in sources:
            url = bl.source_url(source)
            try:
                domains |= bl.parse_hosts(self._fetch(url))
                log.info(f"Blocklist: downloaded {url} — running total {len(domains)} domains")
            except Exception as e:
                log.warning(f"Blocklist: failed to download {url}: {e}")
                failed.append(source)
        if not domains:
            return None, 0, failed
        return bl.render(domains, sources), len(domains), failed

    def update_now(self) -> dict:
        """Download, merge and upload now (upload skipped if unchanged)."""
        content, count, failed = self.build_blocklist()
        if content is None:
            if failed:
                raise DownloadFailedError(f"All sources failed to download: {', '.join(failed)}")
            raise NoSourcesError("No blocklist sources configured")
        self._upload_if_changed(content, count, self._now_utc())
        out = {"success": True, "entries": count,
               "last_updated": self._store.read().get("last_updated")}
        if failed:
            out["failed_sources"] = failed
        return out

    def daily_update(self) -> None:
        """Once per day: refresh the blocklist when sources are configured.
        The first check after start-up skips the download when the router
        already has a list."""
        today = self._today()
        if self._checked_on == today:
            return
        first_check = self._checked_on is None
        self._checked_on = today
        sources = self._store.read().get("blocklist_sources", [])
        if not sources:
            return
        if first_check:
            try:
                if self._router.has_blocklist():
                    log.info("Blocklist already on router — skipping startup download")
                    return
            except Exception:
                pass
        content, count, _ = self.build_blocklist()
        if not content:
            return
        if self._upload_if_changed(content, count, self._now().isoformat()):
            log.info(f"Blocklist auto-update: {count} domains from {len(sources)} source(s)")

    # ── Targets ──────────────────────────────────────────────────────────

    def sync(self) -> None:
        """Load the blocklist into exactly the dnsmasq instances of groups
        with ad blocking on. Never raises."""
        try:
            ifaces = set(self._targets())
            # Groups want it but the router lost the file (new router): re-download.
            if ifaces and not self._router.has_blocklist():
                self._redownload()
            self._router.sync_adblock(ifaces)
        except Exception as e:
            log.warning(f"Adblock sync failed: {e}")

    # ── Internal ─────────────────────────────────────────────────────────

    def _upload_if_changed(self, content: str, count: int, stamp: str) -> bool:
        new_hash = bl.content_hash(content)
        changed = new_hash != self._store.read().get("blocklist_hash")
        if changed:
            self._router.upload_blocklist(content)
        else:
            log.info("Blocklist unchanged (%d domains) — skipping upload", count)

        def edit(s):
            s["last_updated"] = stamp
            s["domain_count"] = count
            s["blocklist_hash"] = new_hash
        self._store.mutate(edit)
        return changed

    def _redownload(self) -> None:
        try:
            content, count, failed = self.build_blocklist()
            if content:
                self._router.upload_blocklist(content)

                def edit(s):
                    s["blocklist_hash"] = bl.content_hash(content)
                    s["domain_count"] = count
                self._store.mutate(edit)
                log.info(f"Adblock: re-downloaded blocklist ({count} domains)")
            if failed:
                log.warning(f"Adblock: some sources failed: {failed}")
        except Exception as e:
            log.warning(f"Adblock: blocklist re-download failed: {e}")

    def _today(self) -> str:
        return self._now().strftime("%Y-%m-%d")

    @staticmethod
    def _now_utc() -> str:
        return datetime.now(timezone.utc).isoformat()
