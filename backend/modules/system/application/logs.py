"""App log files (app.log, error.log, access.log): list, tail, clear."""

from __future__ import annotations

from modules.system.application.ports import LogFiles
from modules.system.domain import rules


class LogNotFound(LookupError):
    pass


class LogsService:
    def __init__(self, files: LogFiles):
        self._files = files

    def list(self) -> list[dict]:
        return self._files.list()

    def tail(self, name: str, lines: int = 200) -> dict:
        self._check(name)
        all_lines = self._files.read(name)
        if all_lines is None:
            raise LogNotFound(name)
        return {"name": name, "total_lines": len(all_lines),
                "lines": all_lines[-lines:] if len(all_lines) > lines else all_lines}

    def clear(self, name: str) -> None:
        self._check(name)
        self._files.clear(name)

    @staticmethod
    def _check(name: str) -> None:
        if not rules.valid_log_name(name):
            raise ValueError("Invalid log name")
