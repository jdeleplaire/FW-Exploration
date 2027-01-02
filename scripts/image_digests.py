"""Empreintes d'une image exportée par Docker ou Podman : manifeste et configuration.

Selon son stockage, Docker désigne une image par l'une ou l'autre : les deux sont publiées, pour que
l'identifiant affiché sur l'hôte puisse être comparé. Celle du manifeste manque dans une archive de
Podman.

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
    """Empreintes de la seule image de l'archive ; sans manifeste si elle vient de Podman."""
    with tarfile.open(path) as archive:
        (saved,) = _read(archive, "manifest.json")
        found = {"image": saved["RepoTags"][0]}
        if "index.json" in archive.getnames():
            (entry,) = _read(archive, "index.json")["manifests"]
            found["manifeste"] = entry["digest"]
    found["configuration"] = "sha256:" + saved["Config"].rpartition("/")[2].removesuffix(".json")
    return found


if __name__ == "__main__":
    for label, value in digests(Path(sys.argv[1])).items():
        sys.stdout.write(f"{label}: {value}\n")
