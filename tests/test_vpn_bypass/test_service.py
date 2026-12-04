"""VpnBypassService against a real ConfigStore (tmp file) and a fake router port."""

from unittest.mock import MagicMock

import pytest

from modules.vpn_bypass.adapters.outbound.config_store import ConfigBypassStore
from modules.vpn_bypass.application.service import VpnBypassService
from shared.persistence.config_store import ConfigStore


def _blocks():
    return [{"label": "IPs", "rules": [{"type": "cidr", "value": "10.0.0.0/8"}]}]


def _exc(id_="byp_1", **kw):
    e = {"id": id_, "name": "X", "enabled": True, "scope": "global",
         "scope_target": None, "rule_blocks": _blocks()}
    e.update(kw)
    return e


@pytest.fixture
def cfg(tmp_path):
    return ConfigStore(tmp_path / "config.json", defaults={"router_ip": "192.168.8.1"})


@pytest.fixture
def router():
    r = MagicMock()
    r.check_dnsmasq_full.return_value = False
    return r


def _svc(cfg, router, vb=None, ipsets=None):
    if vb is not None:
        cfg.update(vpn_bypass=vb)
    return VpnBypassService(router, ConfigBypassStore(lambda: cfg), lambda: ipsets or {})


def _vb(cfg):
    return cfg.get().get("vpn_bypass", {})


class TestOverview:
    def test_exceptions_and_presets(self, cfg, router):
        out = _svc(cfg, router, {"exceptions": [_exc()], "dnsmasq_full_installed": True}).get_overview()
        assert len(out["exceptions"]) == 1
        assert out["presets"]["lol"]["builtin"] is True and "rule_blocks" in out["presets"]["lol"]

    def test_remembers_dnsmasq_full_once_detected(self, cfg, router):
        router.check_dnsmasq_full.return_value = True
        assert _svc(cfg, router, {}).get_overview()["dnsmasq_full_installed"] is True
        assert _vb(cfg)["dnsmasq_full_installed"] is True


class TestExceptions:
    def test_add_persists_and_applies(self, cfg, router):
        out = _svc(cfg, router, ipsets={"g1": "src_mac_300"}).add_exception(
            {"name": "My Rule", "scope": "global", "rule_blocks": _blocks()})
        assert out["exception"]["id"].startswith("byp_")
        assert _vb(cfg)["exceptions"][0]["name"] == "My Rule"
        router.apply_all.assert_called_once_with(_vb(cfg)["exceptions"], {"g1": "src_mac_300"})

    def test_add_from_preset_copies_blocks(self, cfg, router):
        exc = _svc(cfg, router).add_exception({"name": "LoL", "preset_id": "lol"})["exception"]
        assert exc["preset_id"] == "lol" and len(exc["rule_blocks"]) == 3

    def test_add_requires_rules(self, cfg, router):
        with pytest.raises(ValueError, match="At least one rule block"):
            _svc(cfg, router).add_exception({"name": "Empty"})
        router.apply_all.assert_not_called()

    def test_add_validates_scope(self, cfg, router):
        with pytest.raises(ValueError, match="scope_target.*required"):
            _svc(cfg, router).add_exception({"name": "Bad", "scope": "custom", "rule_blocks": _blocks()})
        assert _vb(cfg) == {}

    def test_update(self, cfg, router):
        out = _svc(cfg, router, {"exceptions": [_exc()]}).update_exception("byp_1", {"name": "New"})
        assert out["exception"]["name"] == "New" and _vb(cfg)["exceptions"][0]["name"] == "New"

    def test_update_missing_raises_and_writes_nothing(self, cfg, router):
        svc = _svc(cfg, router, {"exceptions": []})
        with pytest.raises(ValueError, match="not found"):
            svc.update_exception("byp_nope", {"name": "X"})
        router.apply_all.assert_not_called()

    def test_remove(self, cfg, router):
        assert _svc(cfg, router, {"exceptions": [_exc()]}).remove_exception("byp_1")["success"]
        assert _vb(cfg)["exceptions"] == []
        router.apply_all.assert_called_once_with([], {})

    def test_toggle(self, cfg, router):
        out = _svc(cfg, router, {"exceptions": [_exc()]}).toggle_exception("byp_1", False)
        assert out["exception"]["enabled"] is False


class TestPresets:
    def test_save_custom(self, cfg, router):
        out = _svc(cfg, router).save_custom_preset({"name": "My Game", "rule_blocks": _blocks()})
        assert _vb(cfg)["custom_presets"][out["preset_id"]]["name"] == "My Game"

    def test_builtin_is_protected(self, cfg, router):
        svc = _svc(cfg, router)
        with pytest.raises(ValueError, match="built-in"):
            svc.save_custom_preset({"id": "lol", "name": "Fake"})
        with pytest.raises(ValueError, match="built-in"):
            svc.delete_custom_preset("lol")

    def test_delete_custom(self, cfg, router):
        svc = _svc(cfg, router, {"custom_presets": {"custom_1": {"name": "A"}}})
        svc.delete_custom_preset("custom_1")
        assert _vb(cfg)["custom_presets"] == {}


class TestGroupDeleted:
    def test_drops_group_and_disables_emptied_exceptions(self, cfg, router):
        svc = _svc(cfg, router, {"exceptions": [
            _exc("byp_1", scope="custom", scope_target=["prof_123"]),
            _exc("byp_2", scope="custom", scope_target=["prof_123", "prof_9"]),
            _exc("byp_3"),
        ]})
        svc.on_group_deleted("prof_123")
        by_id = {e["id"]: e for e in _vb(cfg)["exceptions"]}
        assert by_id["byp_1"]["enabled"] is False
        assert by_id["byp_2"]["scope_target"] == ["prof_9"] and by_id["byp_2"]["enabled"]
        assert by_id["byp_3"]["enabled"] is True
        router.apply_all.assert_called_once()

    def test_unrelated_group_changes_nothing(self, cfg, router):
        _svc(cfg, router, {"exceptions": [_exc()]}).on_group_deleted("other")
        router.apply_all.assert_not_called()


def test_reapply_all(cfg, router):
    _svc(cfg, router, {"exceptions": [_exc()]}).reapply_all()
    router.apply_all.assert_called_once()
