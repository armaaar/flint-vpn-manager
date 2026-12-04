"""SessionService: SOPS auto-unlock, SSH key path."""

from modules.system.application.session import SessionService, ssh_key_path


def _session(secrets, lifecycle, routers, master):
    def secret():
        if isinstance(master, Exception):
            raise master
        return master
    return SessionService(secrets, routers, lifecycle, secret)


def test_auto_unlock_with_sops_master_password(secrets, lifecycle, routers):
    s = _session(secrets, lifecycle, routers, "master")
    assert s.auto_unlock() is True and s.unlocked
    assert s.auto_unlock() is False          # already unlocked


def test_auto_unlock_skips(secrets, lifecycle, routers):
    assert _session(secrets, lifecycle, routers, None).auto_unlock() is False
    assert _session(secrets, lifecycle, routers, RuntimeError("no sops")).auto_unlock() is False
    assert _session(secrets, lifecycle, routers, "wrong").auto_unlock() is False
    secrets.setup_done = False
    assert _session(secrets, lifecycle, routers, "master").auto_unlock() is False
    assert lifecycle.calls == []


def test_router_is_built_once_from_config(secrets, lifecycle, routers):
    s = _session(secrets, lifecycle, routers, None)
    assert s.router() is s.router() and len(routers.made) == 1


def test_restart_without_secrets_only_locks(secrets, lifecycle, routers):
    s = _session(secrets, lifecycle, routers, None)
    s.restart_for_new_router()
    assert lifecycle.calls == [("lock",)]


def test_ssh_key_path(monkeypatch):
    monkeypatch.delenv("FLINT_SSH_KEY", raising=False)
    assert ssh_key_path({"ssh_key_path": "/k"}) == "/k"
    monkeypatch.setenv("FLINT_SSH_KEY", "/env")
    assert ssh_key_path({"ssh_key_path": "/k"}) == "/env"
