"""Process-wide lock for UCI set→commit sequences.

UCI staging (``/tmp/.uci``) is shared by every writer: a ``uci commit
firewall`` from one thread persists whatever another thread has staged but
not yet committed. Hold ``uci_transaction()`` around the *whole* sequence
(sets/adds/deletes through the final commit), not just around the commit.

Re-entrant, so a coordinator holding it may call helpers that take it too.
It cannot stop other processes (GL's own UI) — only our threads.
"""

import threading
from contextlib import contextmanager

_UCI_LOCK = threading.RLock()


@contextmanager
def uci_transaction():
    with _UCI_LOCK:
        yield
