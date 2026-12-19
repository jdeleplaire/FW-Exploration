"""Contrôle CI des dépendances (contraintes C2 et C5).

Vérifie que :
    * chaque dépendance d'exécution directe du ``pyproject.toml`` a sa fiche dans l'ADR-0003
      (titre de niveau 3 portant son nom) ;
    * le verrou ``uv.lock`` ne contient aucun paquet de télémétrie active (SDK ou exportateur
      OpenTelemetry), FastAPI n'amenant que l'API, sans effet seule.

Usage : ``python scripts/check_dependencies.py`` (code retour 1 en cas de problème).
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs" / "adr" / "0003-dependances-execution.md"
FORBIDDEN_LOCKED = re.compile(r'^name = "(opentelemetry-(?:sdk|exporter[\w-]*)|sentry-sdk)"$', re.M)


def requirement_name(requirement: str) -> str:
    """Nom normalisé d'une exigence PEP 508 (``psycopg[binary]>=3`` → ``psycopg``)."""
    match = re.match(r"[A-Za-z0-9._-]+", requirement)
    return match.group(0).lower().replace("_", "-") if match else requirement


def problems(root: Path = ROOT) -> list[str]:
    """Retourne la liste des problèmes détectés."""
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    adr_text = (root / ADR.relative_to(ROOT)).read_text(encoding="utf-8").lower()
    found: list[str] = []
    for requirement in pyproject["project"]["dependencies"]:
        name = requirement_name(requirement)
        if f"### {name}" not in adr_text:
            found.append(f"dépendance sans fiche dans l'ADR-0003 : {name}")
    lock = (root / "uv.lock").read_text(encoding="utf-8")
    found.extend(f"paquet de télémétrie interdit : {m}" for m in FORBIDDEN_LOCKED.findall(lock))
    return found


def main() -> int:
    """Point d'entrée."""
    found = problems()
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
