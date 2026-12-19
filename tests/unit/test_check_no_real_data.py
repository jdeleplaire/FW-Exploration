"""Tests du hook pre-commit ``scripts/check_no_real_data.py``.

Le hook est un garde-fou de confidentialité (contrainte C10) : on vérifie qu'il bloque bien les
données ressemblant à des données réelles et qu'il laisse passer les plages de documentation.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_no_real_data.py"


def _load_hook() -> ModuleType:
    """Charge le script comme module (il n'appartient pas au paquet ``fwaudit``)."""
    spec = importlib.util.spec_from_file_location("check_no_real_data", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


hook = _load_hook()


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "content",
    [
        "host 192.0.2.10 et 198.51.100.0/24 et 203.0.113.254",
        "bouclage 127.0.0.1, masque 255.255.255.0, any 0.0.0.0",
        "doc v6 2001:db8::1 et 2001:DB8:0:1::/64, bouclage ::1",
        "tranche python x[::2] et horaire 12:30:45 et mac aa:bb:cc:dd:ee:ff",
        "aucune adresse ici",
    ],
)
def test_allowed_content_passes(tmp_path: Path, content: str) -> None:
    assert hook.check_file(_write(tmp_path, "ok.txt", content)) == []


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("serveur 10.1.2.3", "10.1.2.3"),
        ("passerelle 8.8.8.8", "8.8.8.8"),
        ("v6 2a01:e0a::1", "2a01:e0a::1"),
        ("lien local fe80::1:2", "fe80::1:2"),
    ],
)
def test_real_addresses_are_blocked(tmp_path: Path, content: str, expected: str) -> None:
    problems = hook.check_file(_write(tmp_path, "ko.txt", content))
    assert len(problems) == 1
    assert expected in problems[0]


def test_config_signature_blocked_outside_synthetic(tmp_path: Path) -> None:
    path = _write(tmp_path, "fw.txt", "config firewall policy\n    edit 1\nend\n")
    assert any("configuration firewall" in p for p in hook.check_file(path))


def test_main_returns_error_code(tmp_path: Path) -> None:
    ok = _write(tmp_path, "ok.txt", "192.0.2.1")
    ko = _write(tmp_path, "ko.txt", "10.0.0.1")
    assert hook.main([str(ok)]) == 0
    assert hook.main([str(ok), str(ko)]) == 1
