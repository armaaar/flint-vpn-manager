"""VPN bypass use cases — exception and preset CRUD, apply to the router.

Persistence goes through ``BypassStore`` (locked read-modify-write of the
``vpn_bypass`` config section); the router through ``BypassRouter``.
"""

from __future__ import annotations

import logging

from modules.vpn_bypass.application.ports import BypassRouter, BypassStore, GroupIpsets
from modules.vpn_bypass.domain import exceptions as rules

log = logging.getLogger("flintvpn")


class VpnBypassService:
    def __init__(self, router: BypassRouter, store: BypassStore, group_ipsets: GroupIpsets):
        self._router = router
        self._store = store
        self._group_ipsets = group_ipsets

    # ── Read ───────────────────────────────────────────────────────────

    def get_overview(self) -> dict:
        vb = self._store.read()
        dnsmasq_full = vb.get("dnsmasq_full_installed", False)
        if not dnsmasq_full:
            try:
                dnsmasq_full = self._router.check_dnsmasq_full()
                if dnsmasq_full:
                    self._store.mutate(lambda s: s.__setitem__("dnsmasq_full_installed", True))
            except Exception:
                pass
        return {
            "exceptions": vb.get("exceptions", []),
            "presets": rules.all_presets(vb.get("custom_presets", {})),
            "dnsmasq_full_installed": dnsmasq_full,
        }

    # ── Exception CRUD ─────────────────────────────────────────────────

    def add_exception(self, data: dict) -> dict:
        exc = rules.new_exception(data, self._store.read().get("custom_presets", {}))
        vb = self._store.mutate(lambda s: s.setdefault("exceptions", []).append(exc))
        self._apply(vb.get("exceptions", []))
        return {"success": True, "exception": exc}

    def update_exception(self, exc_id: str, data: dict) -> dict:
        found = {}

        def edit(s):
            exc = rules.find(s.get("exceptions", []), exc_id)
            if not exc:
                raise ValueError(f"Exception {exc_id} not found")
            rules.apply_edit(exc, data)
            found["exc"] = exc

        vb = self._store.mutate(edit)
        self._apply(vb.get("exceptions", []))
        return {"success": True, "exception": found["exc"]}

    def remove_exception(self, exc_id: str) -> dict:
        vb = self._store.mutate(lambda s: s.__setitem__(
            "exceptions", [e for e in s.get("exceptions", []) if e.get("id") != exc_id]))
        self._apply(vb["exceptions"])
        return {"success": True}

    def toggle_exception(self, exc_id: str, enabled: bool) -> dict:
        return self.update_exception(exc_id, {"enabled": enabled})

    # ── Preset CRUD ────────────────────────────────────────────────────

    def save_custom_preset(self, data: dict) -> dict:
        preset_id = rules.new_preset_id(data)
        preset = {"name": data.get("name", "Custom Preset"), "rule_blocks": data.get("rule_blocks", [])}
        self._store.mutate(lambda s: s.setdefault("custom_presets", {}).__setitem__(preset_id, preset))
        return {"success": True, "preset_id": preset_id, "preset": preset}

    def delete_custom_preset(self, preset_id: str) -> dict:
        rules.ensure_deletable_preset(preset_id)
        self._store.mutate(lambda s: s.get("custom_presets", {}).pop(preset_id, None))
        return {"success": True}

    # ── dnsmasq-full ───────────────────────────────────────────────────

    def check_dnsmasq_full(self) -> dict:
        return {"installed": self._router.check_dnsmasq_full()}

    def install_dnsmasq_full(self) -> dict:
        result = self._router.install_dnsmasq_full()
        self._store.mutate(lambda s: s.__setitem__("dnsmasq_full_installed", True))
        return {"success": True, "output": result}

    # ── Lifecycle / reactions ──────────────────────────────────────────

    def reapply_all(self) -> None:
        """Re-apply every exception (unlock)."""
        self._apply(self._store.read().get("exceptions", []))

    def on_group_deleted(self, group_id: str) -> None:
        changed = {}
        vb = self._store.mutate(lambda s: changed.__setitem__(
            "v", rules.drop_group(s.get("exceptions", []), group_id)))
        if changed["v"]:
            self._apply(vb.get("exceptions", []))

    def _apply(self, exceptions: list[dict]) -> None:
        self._router.apply_all(exceptions, self._group_ipsets())
