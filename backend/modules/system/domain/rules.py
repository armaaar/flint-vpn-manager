"""Validation for setup, credentials and log names."""

from __future__ import annotations

SETUP_FIELDS = ("proton_user", "proton_pass", "router_pass", "master_password")
MIN_MASTER_PASSWORD = 4
DEFAULT_ROUTER_IP = "192.168.8.1"


def missing_setup_fields(data: dict) -> list[str]:
    return [k for k in SETUP_FIELDS if k not in data]


def check_new_master_password(old: str, new: str) -> None:
    if not old or not new:
        raise ValueError("Both old_password and new_password required")
    if len(new) < MIN_MASTER_PASSWORD:
        raise ValueError(f"New password too short (minimum {MIN_MASTER_PASSWORD} characters)")


def valid_log_name(name: str) -> bool:
    return bool(name) and "/" not in name and ".." not in name and name.endswith(".log")
