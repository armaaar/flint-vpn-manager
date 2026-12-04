"""VPN bypass exceptions — the rules, no I/O.

An exception holds **rule blocks**: rules inside a block are ANDed (one
iptables rule), blocks are ORed (separate rules). Scope is ``global`` or a
list of group IDs and/or device MACs (``group`` / ``device`` / ``custom``).
"""

from __future__ import annotations

import logging
import uuid
from typing import Optional

from modules.vpn_bypass.domain.presets import VPN_BYPASS_PRESETS

log = logging.getLogger("flintvpn")

EDITABLE_FIELDS = ("name", "enabled", "scope", "scope_target", "rule_blocks")


def resolve_preset(preset_id: str, custom_presets: dict) -> Optional[dict]:
    if preset_id in VPN_BYPASS_PRESETS:
        return VPN_BYPASS_PRESETS[preset_id]
    return custom_presets.get(preset_id)


def all_presets(custom_presets: dict) -> dict:
    out = {pid: {**p, "id": pid, "builtin": True} for pid, p in VPN_BYPASS_PRESETS.items()}
    out.update({pid: {**p, "id": pid, "builtin": False} for pid, p in custom_presets.items()})
    return out


def validate_scope(exc: dict) -> None:
    """Normalise ``scope_target`` in place; raise ValueError if invalid."""
    scope = exc.get("scope", "global")
    target = exc.get("scope_target")
    if scope == "global":
        exc["scope_target"] = None
    elif scope in ("group", "device", "custom"):
        if isinstance(target, str):
            target = [target]
            exc["scope_target"] = target
        if not target or not any(t for t in target):
            raise ValueError("scope_target (group IDs and/or MAC addresses) required")
    else:
        raise ValueError(f"Invalid scope: {scope}")


def new_exception(data: dict, custom_presets: dict) -> dict:
    """Build a validated exception from request data (copies preset blocks)."""
    rule_blocks = data.get("rule_blocks", [])
    preset_id = data.get("preset_id")
    if preset_id and not rule_blocks:
        preset = resolve_preset(preset_id, custom_presets)
        if preset:
            rule_blocks = [
                {"label": b.get("label", ""), "rules": list(b.get("rules", []))}
                for b in preset.get("rule_blocks", [])
            ]
    if not rule_blocks or not any(b.get("rules") for b in rule_blocks):
        raise ValueError("At least one rule block with rules is required")
    exc = {
        "id": f"byp_{uuid.uuid4().hex[:8]}",
        "name": data.get("name", "Untitled"),
        "preset_id": preset_id,
        "enabled": data.get("enabled", True),
        "scope": data.get("scope", "global"),
        "scope_target": data.get("scope_target"),
        "rule_blocks": rule_blocks,
    }
    validate_scope(exc)
    return exc


def find(exceptions: list[dict], exc_id: str) -> Optional[dict]:
    return next((e for e in exceptions if e.get("id") == exc_id), None)


def apply_edit(exc: dict, data: dict) -> None:
    for key in EDITABLE_FIELDS:
        if key in data:
            exc[key] = data[key]
    validate_scope(exc)


def drop_group(exceptions: list[dict], group_id: str) -> bool:
    """A group was deleted: remove it from scoped exceptions; an exception
    left with no target is disabled. Returns True if anything changed."""
    changed = False
    for exc in exceptions:
        if exc.get("scope") == "global":
            continue
        target = exc.get("scope_target")
        targets = target if isinstance(target, list) else [target]
        if group_id not in targets:
            continue
        remaining = [t for t in targets if t != group_id]
        if remaining:
            exc["scope_target"] = remaining
        else:
            exc["enabled"] = False
        changed = True
        log.warning("Bypass exception '%s' — removed deleted group %s", exc.get("name"), group_id)
    return changed


def new_preset_id(data: dict) -> str:
    preset_id = data.get("id") or f"custom_{uuid.uuid4().hex[:8]}"
    if preset_id in VPN_BYPASS_PRESETS:
        raise ValueError("Cannot overwrite a built-in preset")
    return preset_id


def ensure_deletable_preset(preset_id: str) -> None:
    if preset_id in VPN_BYPASS_PRESETS:
        raise ValueError("Cannot delete a built-in preset")
