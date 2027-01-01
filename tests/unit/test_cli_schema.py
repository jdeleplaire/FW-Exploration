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
