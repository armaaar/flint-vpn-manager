"""BackgroundJob loop + registry module hooks."""

import threading
import time
from unittest.mock import MagicMock

from service_registry import ServiceRegistry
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


def test_registry_runs_hooks_and_isolates_failures():
    reg = ServiceRegistry()
    bad, good = MagicMock(name="bad"), MagicMock(name="good")
    bad.on_unlock.side_effect = RuntimeError("boom")
    bad.on_lock.side_effect = RuntimeError("boom")
    reg.modules = [bad, good]
    ctx = UnlockContext(router=MagicMock())
    reg.unlock_modules(ctx)
    good.on_unlock.assert_called_once_with(ctx)
    reg.lock_modules()
    good.on_lock.assert_called_once()
