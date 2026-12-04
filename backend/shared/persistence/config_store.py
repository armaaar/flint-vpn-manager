"""ConfigStore — locked, atomic read-modify-write of a JSON config file.

``config.json`` holds settings for every area (router IP, LAN rules, VPN
bypass, split VPN, adblock, …). Several threads wrote it with plain
read → modify → ``write_text``: two concurrent writers lost one update, and
a crash mid-write left a truncated file. Here every write holds a
process-wide lock per file and goes through a temp file + ``os.replace``.

Use ``mutate(fn)`` when a change depends on the current value (nested
sections, lists); ``update(**keys)`` for top-level keys.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def _lock_for(path: Path) -> threading.RLock:
    key = str(Path(path).resolve())
    with _locks_guard:
        return _locks.setdefault(key, threading.RLock())


def atomic_write_json(path: Path, data, indent: int = 2) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=indent)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class ConfigStore:
    def __init__(self, path: Path, defaults: Optional[dict] = None):
        self._path = Path(path)
        self._defaults = defaults or {}
        self._lock = _lock_for(self._path)

    @property
    def path(self) -> Path:
        return self._path

    def get(self) -> dict:
        """A deep copy of the whole config (defaults if the file is missing)."""
        with self._lock:
            if not self._path.exists():
                return copy.deepcopy(self._defaults)
            return json.loads(self._path.read_text())

    def mutate(self, fn: Callable[[dict], Optional[dict]]) -> dict:
        """Read, let *fn* modify (in place or return a new dict), write — atomically."""
        with self._lock:
            cfg = self.get()
            out = fn(cfg)
            if out is not None:
                cfg = out
            atomic_write_json(self._path, cfg)
            return copy.deepcopy(cfg)

    def update(self, **updates) -> dict:
        return self.mutate(lambda cfg: cfg.update(updates))

    def replace(self, cfg: dict) -> None:
        with self._lock:
            atomic_write_json(self._path, cfg)


class ConfigSection:
    """One top-level section (a dict) of a ConfigStore — the storage port
    modules use for their slice of config.json.

    ``store_factory()`` returns the ConfigStore, resolved per call so tests
    can repoint the config file.
    """

    def __init__(self, store_factory: Callable[[], ConfigStore], section: str):
        self._store = store_factory
        self._section = section

    def read(self) -> dict:
        return self._store().get().get(self._section, {}) or {}

    def mutate(self, fn: Callable[[dict], object]) -> dict:
        """Let *fn* edit the section in place; written atomically. Returns
        the saved section. If *fn* raises, nothing is written."""
        out: dict = {}

        def edit(cfg):
            section = cfg.get(self._section)
            if not isinstance(section, dict):
                section = cfg[self._section] = {}
            fn(section)
            out["s"] = section

        self._store().mutate(edit)
        return out["s"]
