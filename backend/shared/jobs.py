"""BackgroundJob — a named daemon thread running a function on an interval.

Replaces ad-hoc ``threading.Thread`` + ``Event`` loops. Exceptions in the
function are logged and the loop keeps going; ``stop()`` wakes the thread
immediately instead of waiting out the interval.
"""

from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

log = logging.getLogger("flintvpn")


class BackgroundJob:
    def __init__(
        self,
        name: str,
        interval: float,
        fn: Callable[[], None],
        initial_delay: float = 0.0,
    ):
        self.name = name
        self.interval = interval
        self._fn = fn
        self._initial_delay = initial_delay
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name=self.name, daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout)
        self._thread = None

    def trigger(self) -> None:
        """Run the next iteration now instead of after the interval."""
        self._wake.set()

    def _sleep(self, seconds: float) -> bool:
        """Sleep up to ``seconds``; returns False when stopping."""
        self._wake.wait(seconds)
        self._wake.clear()
        return not self._stop.is_set()

    def _loop(self) -> None:
        if self._initial_delay and not self._sleep(self._initial_delay):
            return
        while not self._stop.is_set():
            try:
                self._fn()
            except Exception as e:  # keep the loop alive
                log.warning(f"Background job {self.name} failed: {e}", exc_info=True)
            if not self._sleep(self.interval):
                return
