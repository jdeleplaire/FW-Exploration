"""Contrôle CI des exceptions au scan d'image (contrainte C7, ADR-0011).

Chaque entrée ``- vulnerability:`` de ``deploy/docker/grype.yaml`` doit :
    * être précédée d'un commentaire ``# ADR-NNNN, expire le AAAA-MM-JJ`` ;
    * avoir une date d'expiration non dépassée ;
    * citer une CVE mentionnée dans l'ADR indiqué.

Usage : ``python scripts/check_scan_exceptions.py`` (code retour 1 en cas de problème).
Bibliothèque standard uniquement : le script tourne aussi hors de l'environnement uv.
"""

from __future__ import annotations

import datetime as dt
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPIRY = re.compile(r"^\s*#\s*(ADR-\d{4}), expire le (\d{4}-\d{2}-\d{2})\b")
ENTRY = re.compile(r"^\s*-\s*vulnerability:\s*(\S+)\s*$")


def adr_text(root: Path, adr: str) -> str | None:
    """Contenu de l'ADR ``ADR-NNNN`` (``None`` s'il n'existe pas)."""
    matches = sorted((root / "docs" / "adr").glob(f"{adr.removeprefix('ADR-')}-*.md"))
    return matches[0].read_text(encoding="utf-8") if matches else None


def problems(root: Path = ROOT, today: dt.date | None = None) -> list[str]:
    """Liste des exceptions invalides (vide si toutes sont conformes)."""
    today = today or dt.datetime.now(dt.UTC).date()
    found: list[str] = []
    pending: tuple[str, dt.date] | None = None
    config = root / "deploy" / "docker" / "grype.yaml"
    for number, line in enumerate(config.read_text(encoding="utf-8").splitlines(), start=1):
        if expiry := EXPIRY.match(line):
            pending = (expiry.group(1), dt.date.fromisoformat(expiry.group(2)))
            continue
        entry = ENTRY.match(line)
        if not entry:
            continue
        vulnerability = entry.group(1)
        if pending is None:
            found.append(f"ligne {number} : {vulnerability} sans ADR ni date d'expiration")
            continue
        adr, expires = pending
        pending = None
        if expires < today:
            found.append(f"ligne {number} : exception {vulnerability} expirée le {expires}")
        text = adr_text(root, adr)
        if text is None or vulnerability not in text:
            found.append(f"ligne {number} : {vulnerability} absente de l'{adr}")
    return found


def main() -> int:
    """Point d'entrée : affiche les problèmes et renvoie le code retour."""
    found = problems()
    for problem in found:
        print(f"Exception de scan invalide — {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
