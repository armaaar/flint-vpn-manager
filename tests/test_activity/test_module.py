"""ActivityModule wiring: unlock builds the session, lock drops it."""

from unittest.mock import MagicMock

from modules.activity.module import ActivityModule
from shared.module import Module, UnlockContext


def test_module_lifecycle(tmp_path):
    m = ActivityModule(tmp_path, start_jobs=False)
    assert isinstance(m, Module)
    assert m.blueprint().name == "activity"
    assert m._session is None

    ctx = UnlockContext(router=MagicMock(), bridges={"legacy_registry": MagicMock()})
    m.on_unlock(ctx)
    assert m._session is not None
    assert (tmp_path / "activity.duckdb").exists()
    assert {j.name for j in m._session.jobs} == {"activity-collect", "activity-repair", "activity-enrich"}
    assert not any(j.running for j in m._session.jobs)

    m.on_unlock(ctx)  # re-unlock replaces the session, keeps the store
    m.on_lock()
    assert m._session is None
