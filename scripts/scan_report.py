"""Rapport de scan lisible et daté, d'après un ou plusieurs résultats JSON de Grype.

Usage : ``python scripts/scan_report.py scan-image.json scan-embarque.json > rapport-scan.md``
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SEVERITIES = {
    "Critical": "critique",
    "High": "haute",
    "Medium": "moyenne",
    "Low": "basse",
    "Negligible": "négligeable",
    "Unknown": "inconnue",
}
BLOCKING = {"Critical", "High"}


def rows(scan: dict[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """Lignes (gravité, identifiant, composant, version, correctif), les plus graves d'abord."""
    order = list(SEVERITIES)
    found = {
        (
            match["vulnerability"].get("severity", "Unknown"),
            match["vulnerability"]["id"],
            match["artifact"]["name"],
            match["artifact"]["version"],
            ", ".join(match["vulnerability"].get("fix", {}).get("versions", [])) or "aucun",
        )
        for match in scan["matches"]
    }
    return sorted(found, key=lambda row: (order.index(row[0]), *row[1:]))


def render(paths: list[Path]) -> str:
    """Document Markdown : verdict, puis un tableau par scan."""
    scans = [(path.name, json.loads(path.read_text(encoding="utf-8"))) for path in paths]
    blocking = sum(row[0] in BLOCKING for _name, scan in scans for row in rows(scan))
    verdict = f"NON CONFORME : {blocking} haute(s) ou critique(s)" if blocking else "conforme"
    lines = ["# Rapport de scan de vulnérabilités", "", f"Résultat : **{verdict}**."]
    for name, scan in scans:
        found, tool = rows(scan), scan["descriptor"]
        counts = Counter(row[0] for row in found)
        total = ", ".join(f"{label} {counts[key]}" for key, label in SEVERITIES.items())
        stamp = tool.get("timestamp", "date inconnue")
        lines += ["", f"## {name}", "", f"{tool['name']} {tool['version']}, {stamp}. {total}."]
        if found:
            lines += ["", "| Gravité | Vulnérabilité | Composant | Version | Correctif |"]
            lines += ["|---|---|---|---|---|"]
            lines += [f"| {SEVERITIES[row[0]]} | {' | '.join(row[1:])} |" for row in found]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render([Path(a) for a in sys.argv[1:]]))
