"""Tests de la liste des composants et licences."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "component_list.py"
spec = importlib.util.spec_from_file_location("component_list", SCRIPT)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_render(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    data = {
        "metadata": {"timestamp": "2027-01-01T00:00:00Z"},
        "components": [
            {"type": "library", "name": "b", "version": "2", "licenses": [{"expression": "MIT"}]},
            {"type": "library", "name": "A", "licenses": [{"license": {"name": "X |\n Y"}}]},
            {"type": "library", "name": "c", "version": "1"},
            {"type": "file", "name": "/etc/passwd"},
        ],
    }
    sbom.write_text(json.dumps(data), encoding="utf-8")
    text = module.render([sbom])
    assert "## sbom.json (2027-01-01T00:00:00Z)" in text
    assert text.endswith("| A |  | X / Y |\n| b | 2 | MIT |\n| c | 1 | non déclarée |\n")
