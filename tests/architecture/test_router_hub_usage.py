"""Every ``ctx.router.<attr>`` a module reads at unlock must exist on the
real hub. Module tests pass ``MagicMock()`` routers that accept any
attribute, so a removed hub accessor would otherwise only fail live."""

import re
from pathlib import Path

import pytest

from modules.vpn_routing.adapters.outbound.router_api import RouterAPI

MODULES = Path(__file__).resolve().parents[2] / "backend" / "modules"
_USE = re.compile(r"\bctx\.router\.(\w+)")


@pytest.mark.parametrize("path", sorted(MODULES.glob("*/module.py")), ids=lambda p: p.parent.name)
def test_unlock_uses_existing_hub_attributes(path):
    missing = {a for a in _USE.findall(path.read_text()) if not hasattr(RouterAPI, a)}
    assert not missing, f"{path.parent.name}: RouterAPI has no {sorted(missing)}"
