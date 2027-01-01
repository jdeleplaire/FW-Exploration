"""Contrôle CI des dépendances (justification, télémétrie).

Vérifie que :
    * chaque dépendance d'exécution directe du ``pyproject.toml`` a sa ligne de
      justification dans le tableau « Dépendances » de ``docs/PLAN.md`` ;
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
PLAN = ROOT / "docs" / "PLAN.md"
FORBIDDEN_LOCKED = re.compile(r'^name = "(opentelemetry-(?:sdk|exporter[\w-]*)|sentry-sdk)"$', re.M)


def requirement_name(requirement: str) -> str:
    """Nom normalisé d'une exigence PEP 508 (``bandit[toml]>=1`` → ``bandit``)."""
    match = re.match(r"[A-Za-z0-9._-]+", requirement)
    return match.group(0).lower().replace("_", "-") if match else requirement


def problems(root: Path = ROOT) -> list[str]:
    """Retourne la liste des problèmes détectés."""
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    plan = (root / PLAN.relative_to(ROOT)).read_text(encoding="utf-8").lower()
    found: list[str] = []
    for requirement in pyproject["project"]["dependencies"]:
        name = requirement_name(requirement)
        if f"\n| {name} |" not in plan:
            found.append(f"dépendance sans justification dans docs/PLAN.md : {name}")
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
