"""Tests de cohérence des fichiers de déploiement.

Un fichier monté par Docker Compose mais absent du dépôt (par exemple exclu par un motif de
``.gitignore``) fait créer par Docker un répertoire vide à sa place, et le conteneur ne démarre
pas. On vérifie donc que chaque fichier monté existe et est versionné.
"""

from __future__ import annotations

import shutil
import subprocess  # nosec B404 - appel à git avec arguments fixes, sans shell
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "deploy" / "docker" / "compose.yaml"

# Fournis par l'exploitant sur la machine de lab, jamais commités (contrainte C10).
OPERATOR_PROVIDED = {"tls", "secrets"}


def _bind_sources() -> list[Path]:
    """Retourne les sources relatives des montages de type bind déclarés dans Compose.

    Returns:
        Chemins absolus des sources, hors répertoires fournis par l'exploitant.
    """
    compose: dict[str, Any] = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    sources: list[Path] = []
    for service in compose["services"].values():
        for volume in service.get("volumes", []):
            source = str(volume).split(":", 1)[0]
            if not source.startswith("."):
                continue  # volume nommé
            if Path(source).name in OPERATOR_PROVIDED:
                continue
            sources.append((COMPOSE.parent / source).resolve())
    return sources


def test_compose_declares_bind_mounts() -> None:
    assert any(path.name == "fwaudit.nginx" for path in _bind_sources())


@pytest.mark.parametrize("source", _bind_sources(), ids=lambda path: path.name)
def test_bind_mount_source_is_a_file(source: Path) -> None:
    assert source.is_file(), f"{source} est monté par Compose mais n'est pas un fichier"


@pytest.mark.parametrize("source", _bind_sources(), ids=lambda path: path.name)
def test_bind_mount_source_is_not_ignored(source: Path) -> None:
    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("dépôt git indisponible")
    result = subprocess.run(  # noqa: S603  # nosec B603 - arguments fixes
        [git, "-C", str(ROOT), "check-ignore", "-q", str(source)],
        check=False,
    )
    assert result.returncode == 1, f"{source} est ignoré par .gitignore et ne serait pas versionné"
