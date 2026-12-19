"""Tests du contrôle des exceptions au scan d'image (ADR-0011)."""

from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_scan_exceptions.py"
TODAY = dt.date(2027, 1, 1)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_scan_exceptions", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = _load()


def _repo(tmp_path: Path, config: str, adr: str = "CVE-2026-0001") -> Path:
    (tmp_path / "deploy" / "docker").mkdir(parents=True)
    (tmp_path / "deploy" / "docker" / "grype.yaml").write_text(config, encoding="utf-8")
    (tmp_path / "docs" / "adr").mkdir(parents=True)
    (tmp_path / "docs" / "adr" / "0011-exceptions.md").write_text(adr, encoding="utf-8")
    return tmp_path


VALID = (
    "ignore:\n"
    "  # ADR-0011, expire le 2027-01-18 : Medium, aucun correctif.\n"
    "  - vulnerability: CVE-2026-0001\n"
    '    package: {name: libc6, version: "1", type: deb}\n'
)


def test_valid_exception(tmp_path: Path) -> None:
    """Une exception datée, non expirée et citée dans l'ADR est acceptée."""
    assert check.problems(_repo(tmp_path, VALID), TODAY) == []


def test_empty_list(tmp_path: Path) -> None:
    """Aucune exception : rien à signaler."""
    assert check.problems(_repo(tmp_path, "ignore: []\n"), TODAY) == []


def test_expired_exception(tmp_path: Path) -> None:
    """Une exception dont la date est dépassée fait échouer le contrôle."""
    found = check.problems(_repo(tmp_path, VALID), dt.date(2027, 1, 19))
    assert found == ["ligne 3 : exception CVE-2026-0001 expirée le 2027-01-18"]


def test_missing_expiry(tmp_path: Path) -> None:
    """Une entrée sans commentaire d'expiration est refusée."""
    config = "ignore:\n  - vulnerability: CVE-2026-0001\n"
    found = check.problems(_repo(tmp_path, config), TODAY)
    assert found == ["ligne 2 : CVE-2026-0001 sans ADR ni date d'expiration"]


def test_expiry_applies_to_one_entry_only(tmp_path: Path) -> None:
    """Le commentaire d'expiration ne couvre que l'entrée qui le suit."""
    config = VALID + "  - vulnerability: CVE-2026-0002\n"
    found = check.problems(_repo(tmp_path, config, "CVE-2026-0001 CVE-2026-0002"), TODAY)
    assert found == ["ligne 5 : CVE-2026-0002 sans ADR ni date d'expiration"]


def test_cve_not_in_adr(tmp_path: Path) -> None:
    """Une CVE absente de l'ADR cité est refusée."""
    found = check.problems(_repo(tmp_path, VALID, "autre texte"), TODAY)
    assert found == ["ligne 3 : CVE-2026-0001 absente de l'ADR-0011"]


def test_unknown_adr(tmp_path: Path) -> None:
    """Un ADR inexistant est signalé."""
    config = VALID.replace("ADR-0011", "ADR-0099")
    found = check.problems(_repo(tmp_path, config), TODAY)
    assert found == ["ligne 3 : CVE-2026-0001 absente de l'ADR-0099"]


def test_repository_configuration_is_valid() -> None:
    """La configuration du dépôt est conforme à la date du jour."""
    assert check.problems() == []


def test_main_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``main`` renvoie 1 et affiche les problèmes."""
    monkeypatch.setattr(check, "problems", lambda: ["ligne 1 : x"])
    assert check.main() == 1
    monkeypatch.setattr(check, "problems", list)
    assert check.main() == 0
