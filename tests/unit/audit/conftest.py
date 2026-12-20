"""Outils communs aux tests d'audit : packs temporaires, règles minimales, documents NIR."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from fwaudit.audit.loader import RulePack, load_packs
from fwaudit.model.document import NirDocument
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.registry import detect_parser

ROOT = Path(__file__).resolve().parents[3]
RULES = ROOT / "rules"
SYNTHETIC = ROOT / "tests" / "fixtures" / "synthetic"
PAN_FIXTURES = SYNTHETIC / "parsers" / "paloalto"
AUDIT_CASES = SYNTHETIC / "audit" / "audit_cases.xml"
IMPORTED_AT = datetime(2026, 12, 19, 10, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 20, 8, 0, tzinfo=UTC)


def parse_file(path: Path) -> NirDocument:
    """Analyse une fixture synthétique avec le parseur détecté (PAN-OS ou Panorama)."""
    data = path.read_bytes()
    request = ParseRequest(data, path.name, IMPORTED_AT, bytes(range(32)))
    return detect_parser(data).parse(request).document


def rule_data(**overrides: Any) -> dict[str, Any]:
    """Règle minimale valide (référentiel ANSSI), modifiable champ par champ."""
    data: dict[str, Any] = {
        "id": "ANSSI-TST-001",
        "title": "Règle de test",
        "description": "Description de test.",
        "referential": "anssi",
        "reference": {"document": "Document de test", "section": "1"},
        "severity": "medium",
        "condition": {"subject": "security_rule", "match": {"fact": "enabled", "is": False}},
        "remediation": {"generic": "Corriger.", "paloalto": "Corriger sur PAN-OS."},
    }
    data.update(overrides)
    return data


def manifest_data(pack_id: str = "anssi", **overrides: Any) -> dict[str, Any]:
    """Manifeste minimal valide."""
    data: dict[str, Any] = {
        "id": pack_id,
        "title": "Pack de test",
        "version": "1.0.0",
        "referential": "anssi",
        "nir": [1],
    }
    data.update(overrides)
    return data


def write_pack(
    root: Path,
    rules: dict[str, dict[str, Any]],
    manifest: dict[str, Any] | None = None,
    name: str = "anssi",
) -> Path:
    """Écrit un pack ``root/name`` : manifeste et un fichier par règle."""
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "pack.yaml").write_text(
        yaml.safe_dump(manifest if manifest is not None else manifest_data(name)),
        encoding="utf-8",
    )
    for filename, data in rules.items():
        (directory / filename).write_text(yaml.safe_dump(data, allow_unicode=True), "utf-8")
    return directory


@pytest.fixture(scope="session")
def packs() -> list[RulePack]:
    """Packs livrés (``rules/``)."""
    return load_packs(RULES)


@pytest.fixture(scope="session")
def audit_cases() -> NirDocument:
    """Document NIR de la fixture d'audit."""
    return parse_file(AUDIT_CASES)


def replace_context(document: NirDocument, name: str, **update: Any) -> NirDocument:
    """Copie de ``document`` où le contexte ``name`` du premier équipement est modifié."""
    device = document.devices[0]
    contexts = tuple(c.model_copy(update=update) if c.name == name else c for c in device.contexts)
    devices = (device.model_copy(update={"contexts": contexts}), *document.devices[1:])
    return document.model_copy(update={"devices": devices})


def replace_meta(document: NirDocument, **update: Any) -> NirDocument:
    """Copie de ``document`` avec des métadonnées modifiées."""
    return document.model_copy(update={"meta": document.meta.model_copy(update=update)})
