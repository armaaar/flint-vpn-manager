"""``LogFiles`` over the project's ``logs/`` directory."""

from __future__ import annotations

from pathlib import Path
from typing import Optional


class DirLogFiles:
    def __init__(self, log_dir: Path):
        self._dir = Path(log_dir)

    def list(self) -> list[dict]:
        out = []
        for f in sorted(self._dir.glob("*.log")):
            st = f.stat()
            out.append({"name": f.name, "size": st.st_size, "modified": st.st_mtime})
        return out

    def read(self, name: str) -> Optional[list[str]]:
        f = self._dir / name
        if not f.exists():
            return None
        return f.read_text(errors="replace").splitlines()

    def clear(self, name: str) -> None:
        f = self._dir / name
        if f.exists():
            f.write_text("")
