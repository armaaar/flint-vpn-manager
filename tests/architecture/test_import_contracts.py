"""Architecture tests: import-linter contracts + module registration.

Every package under backend/modules/ must appear in the per-module layers
contract in .importlinter, so a new module can't silently skip the
domain <- application <- adapters <- module dependency rule.
"""

import configparser
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
CONFIG = ROOT / ".importlinter"


def _module_packages() -> list[str]:
    mod_dir = BACKEND / "modules"
    return sorted(
        p.name for p in mod_dir.iterdir()
        if p.is_dir() and (p / "__init__.py").exists()
    )


def _lint_imports_cmd() -> list[str]:
    exe = shutil.which("lint-imports", path=str(Path(sys.executable).parent))
    if exe:
        return [exe]
    pytest.skip("import-linter not installed")


def test_import_contracts_hold():
    env = dict(os.environ, PYTHONPATH=str(BACKEND))
    result = subprocess.run(
        _lint_imports_cmd() + ["--config", str(CONFIG), "--no-cache"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_every_module_has_a_layers_contract():
    parser = configparser.ConfigParser()
    parser.read(CONFIG)
    section = "importlinter:contract:module-layers"
    containers: set[str] = set()
    if parser.has_section(section):
        containers = {
            c.strip() for c in parser.get(section, "containers").splitlines()
            if c.strip()
        }
    missing = [m for m in _module_packages() if f"modules.{m}" not in containers]
    assert not missing, (
        f"modules missing from [{section}] containers in .importlinter: {missing}"
    )
