"""Liste des composants et de leurs licences, d'après un ou plusieurs SBOM CycloneDX (JSON).

Usage : ``python scripts/component_list.py sbom-python.json sbom-image.json > composants.md``
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

UNKNOWN = "non déclarée"


def licences(component: dict[str, Any]) -> str:
    """Licences déclarées d'un composant CycloneDX."""
    names: list[str] = []
    for choice in component.get("licenses", []):
        licence = choice.get("license", {})
        name = choice.get("expression") or licence.get("id") or licence.get("name")
        if name:
            names.append(" ".join(str(name).split())[:80].replace("|", "/"))
    return ", ".join(dict.fromkeys(names)) or UNKNOWN


def components(sbom: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Triplets (nom, version, licences) des composants logiciels, triés par nom."""
    found = {
        (str(c["name"]), str(c.get("version", "")), licences(c))
        for c in sbom.get("components", [])
        if c.get("type") != "file"
    }
    return sorted(found, key=lambda item: (item[0].lower(), item[1]))


def render(paths: list[Path]) -> str:
    """Document Markdown : un tableau par SBOM."""
    lines = ["# Composants et licences"]
    for path in paths:
        sbom = json.loads(path.read_text(encoding="utf-8"))
        stamp = sbom.get("metadata", {}).get("timestamp", "date inconnue")
        lines += ["", f"## {path.name} ({stamp})", "", "| Composant | Version | Licence |"]
        lines += ["|---|---|---|"]
        lines += [f"| {n} | {v} | {licence} |" for n, v, licence in components(sbom)]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render([Path(a) for a in sys.argv[1:]]))
