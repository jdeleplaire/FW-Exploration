"""Empreintes d'une image exportée par ``docker save`` : manifeste et configuration.

Selon son stockage, Docker désigne une image par l'une ou l'autre : les deux sont publiées, pour que
l'identifiant affiché sur l'hôte puisse être comparé.

Usage : ``python scripts/image_digests.py image.tar``
"""

from __future__ import annotations

import json
import sys
import tarfile
from pathlib import Path
from typing import Any


def _read(archive: tarfile.TarFile, name: str) -> Any:
    member = archive.extractfile(name)
    if member is None:
        msg = f"{name} n'est pas un fichier"
        raise ValueError(msg)
    return json.load(member)


def digests(path: Path) -> dict[str, str]:
    """Empreintes du manifeste et de la configuration de la seule image de l'archive."""
    with tarfile.open(path) as archive:
        (entry,) = _read(archive, "index.json")["manifests"]
        (saved,) = _read(archive, "manifest.json")
    return {
        "image": saved["RepoTags"][0],
        "manifeste": entry["digest"],
        "configuration": "sha256:" + saved["Config"].rpartition("/")[2].removesuffix(".json"),
    }


if __name__ == "__main__":
    for label, value in digests(Path(sys.argv[1])).items():
        sys.stdout.write(f"{label}: {value}\n")
