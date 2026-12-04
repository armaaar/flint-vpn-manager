"""Temporary bridges into not-yet-migrated legacy code.

- ``LegacyAssignments`` → ``VPNService._resolve_device_assignments`` over
  ``profile_store`` (device → group); becomes the vpn_routing module's
  public API when it migrates.
"""

from __future__ import annotations


class LegacyAssignments:
    def __init__(self, registry):
        self._registry = registry

    def __call__(self) -> dict[str, str]:
        import shared.persistence.profile_store as ps
        return self._registry.get_service()._resolve_device_assignments(ps.load())
