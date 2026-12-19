"""Tests du contrôle des dépendances (fiches ADR et télémétrie)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_dependencies.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_dependencies", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check = _load()


def _project(tmp_path: Path, deps: list[str], adr: str, lock: str) -> Path:
    (tmp_path / "docs" / "adr").mkdir(parents=True)
    (tmp_path / "docs" / "adr" / "0003-dependances-execution.md").write_text(adr)
    quoted = ", ".join(f'"{d}"' for d in deps)
    (tmp_path / "pyproject.toml").write_text(f"[project]\ndependencies = [{quoted}]\n")
    (tmp_path / "uv.lock").write_text(lock)
    return tmp_path


def test_repository_is_compliant() -> None:
    assert check.problems() == []
    assert check.main() == 0


def test_missing_adr_entry_and_telemetry(tmp_path: Path) -> None:
    root = _project(
        tmp_path,
        ["fastapi>=1", "psycopg[binary]>=3", "Nouvelle_Dep"],
        "### fastapi\n### psycopg (3)\n",
        'name = "opentelemetry-api"\nname = "opentelemetry-sdk"\n',
    )
    assert check.problems(root) == [
        "dépendance sans fiche dans l'ADR-0003 : nouvelle-dep",
        "paquet de télémétrie interdit : opentelemetry-sdk",
    ]


def test_requirement_name() -> None:
    assert check.requirement_name("psycopg[binary,pool]>=3.3") == "psycopg"
    assert check.requirement_name("Python_Multipart") == "python-multipart"
