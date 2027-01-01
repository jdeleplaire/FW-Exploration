"""Extrait les commandes d'un guide, pour que la CI exécute exactement ce qu'un lecteur tapera.

Chaque bloc ``bash`` est repris dans l'ordre. Un bloc précédé de ``<!-- essai: non -->`` est ignoré
(saisie interactive, commande propre à un site) ; ``<!-- essai: arrêt -->`` termine la lecture.

Usage : ``python scripts/guide_commands.py docs/guides/installation.md | bash -euo pipefail``
"""

from __future__ import annotations

import sys
from pathlib import Path

SKIP = "<!-- essai: non -->"
STOP = "<!-- essai: arrêt -->"


def commands(text: str) -> str:
    """Commandes des blocs ``bash`` exécutables, dans l'ordre."""
    found: list[str] = []
    block: list[str] | None = None
    skipped = False
    for line in text.splitlines():
        if block is not None:
            if line.strip() == "```":
                if not skipped:
                    found += block
                block, skipped = None, False
            else:
                block.append(line)
        elif line.strip() == STOP:
            break
        elif line.strip() == SKIP:
            skipped = True
        elif line.strip() == "```bash":
            block = []
    return "\n".join(found) + "\n"


if __name__ == "__main__":
    sys.stdout.write(commands(Path(sys.argv[1]).read_text(encoding="utf-8")))
