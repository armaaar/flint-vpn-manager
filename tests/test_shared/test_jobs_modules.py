"""BackgroundJob loop + registry module hooks."""

import threading
import time
from unittest.mock import MagicMock

from modules.system.module import Modules
from shared.jobs import BackgroundJob
from shared.module import UnlockContext


def test_job_runs_repeatedly_and_survives_errors():
    calls = []
    done = threading.Event()

    def fn():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first run fails")
        if len(calls) >= 3:
            done.set()

    job = BackgroundJob("t", interval=0.01, fn=fn)
    job.start()
    assert done.wait(2)
    job.stop()
    assert not job.running


def test_stop_wakes_immediately():
    job = BackgroundJob("t", interval=60, fn=lambda: None)
    job.start()
    t0 = time.time()
    job.stop()
    assert time.time() - t0 < 1


def test_trigger_runs_now():
    hits = []
    job = BackgroundJob("t", interval=60, fn=lambda: hits.append(1))
    job.start()
    deadline = time.time() + 2
    while len(hits) < 1 and time.time() < deadline:
        time.sleep(0.01)
    job.trigger()
    while len(hits) < 2 and time.time() < deadline:
        time.sleep(0.01)
    job.stop()
    assert len(hits) >= 2


def test_module_lifecycle_runs_hooks_and_isolates_failures():
    bad, good = MagicMock(name="bad"), MagicMock(name="good")
    bad.on_unlock.side_effect = RuntimeError("boom")
    bad.on_lock.side_effect = RuntimeError("boom")
    mods = Modules([bad, good])
    router = MagicMock()
    mods.unlock(router, {"k": "v"})
    good.on_unlock.assert_called_once_with(UnlockContext(router=router, secrets={"k": "v"}))
    mods.lock()
    good.on_lock.assert_called_once()


class TestEventBus:
    def test_handlers_run_in_order_and_failures_are_isolated(self):
        from shared.events import EventBus, GroupDeleted
        bus, seen = EventBus(), []
        bus.subscribe(GroupDeleted, lambda e: seen.append(("a", e.group_id)))
        bus.subscribe(GroupDeleted, lambda e: 1 / 0)
        bus.subscribe(GroupDeleted, lambda e: seen.append(("c", e.group_id)))
        bus.publish(GroupDeleted("g1"))
        assert seen == [("a", "g1"), ("c", "g1")]

    def test_other_event_types_not_delivered(self):
        from shared.events import EventBus, GroupDeleted, DevicesChanged
        bus, seen = EventBus(), []
        bus.subscribe(GroupDeleted, seen.append)
        bus.publish(DevicesChanged())
        assert seen == []


class TestConfigStore:
    def test_concurrent_mutations_do_not_lose_updates(self, tmp_path):
        import threading
        from shared.persistence.config_store import ConfigStore
        store = ConfigStore(tmp_path / "config.json", defaults={"items": []})

        def add(i):
            store.mutate(lambda c: c.setdefault("items", []).append(i))

        threads = [threading.Thread(target=add, args=(i,)) for i in range(40)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert sorted(store.get()["items"]) == list(range(40))

    def test_atomic_write_leaves_no_temp_and_keeps_mode(self, tmp_path):
        import os
        from shared.persistence.config_store import ConfigStore
        p = tmp_path / "config.json"
        p.write_text("{}"); os.chmod(p, 0o600)
        ConfigStore(p).update(router_ip="192.168.8.1")
        assert [f.name for f in tmp_path.iterdir()] == ["config.json"]
        assert (p.stat().st_mode & 0o777) == 0o600

    def test_defaults_when_missing(self, tmp_path):
        from shared.persistence.config_store import ConfigStore
        assert ConfigStore(tmp_path / "x.json", {"a": 1}).get() == {"a": 1}
