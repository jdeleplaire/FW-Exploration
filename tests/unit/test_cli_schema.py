"""Test de la commande d'export du schéma NIR (sans configuration ni base de données)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fwaudit.cli import main as cli
from fwaudit.model import NIR_VERSION


def test_export_nir_schema(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Le schéma est écrit au chemin demandé, versionné."""
    output = tmp_path / "schema.json"
    assert cli.main(["export-nir-schema", "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["$id"].endswith(NIR_VERSION)
    assert NIR_VERSION in capsys.readouterr().out


def test_export_nir_schema_default_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sans --output : docs/nir/schema-<version>.json relatif au répertoire courant."""
    (tmp_path / "docs" / "nir").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["export-nir-schema"]) == 0
    assert (tmp_path / "docs" / "nir" / f"schema-{NIR_VERSION}.json").is_file()
