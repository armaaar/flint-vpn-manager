"""Serialised, coalescing ``firewall reload`` and ``vpn-client restart``.

Many paths reload the firewall (≈35 call sites). Two reloads racing on the
router interleave fw3's rebuild with our includes; a burst of them (a group
edit touching devices, LAN rules and tunnels) costs a reload each. Here:

- only one reload runs at a time (in this process);
- a request made while a reload is *already running* waits for it and then
  runs one more (the running one may have started before the caller's UCI
  change was committed); all requests queued behind that share it.

So N concurrent requests cost at most 2 reloads, and every caller returns
only after a reload that started after its request has finished.
"""

from __future__ import annotations

import threading
from typing import Callable


class CoalescingRunner:
    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._requested = 0      # request sequence number
        self._covered = 0        # highest request covered by a finished run
        self._running = False

    def run(self, action: Callable[[], None]) -> None:
        with self._cond:
            self._requested += 1
            mine = self._requested
            while True:
                if self._covered >= mine:
                    return
                if not self._running:
                    self._running = True
                    covers = self._requested
                    break
                self._cond.wait()
        try:
            action()
        finally:
            with self._cond:
                self._running = False
                self._covered = max(self._covered, covers)
                self._cond.notify_all()


FIREWALL_RELOADS = CoalescingRunner()

# ``/etc/init.d/vpn-client restart`` (re-runs rtp2.sh, 5–90s). Two in parallel
# (seen live: a disconnect and a connect a second apart) run two rtp2.sh
# side by side, fighting over the xtables lock and route policy rules.
VPN_CLIENT_RESTARTS = CoalescingRunner()
