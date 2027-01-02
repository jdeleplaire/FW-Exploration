"""Archive « Panorama and devices config bundle » synthétique, assemblée à la demande."""

from __future__ import annotations

import io
import tarfile
from collections.abc import Mapping
from pathlib import Path

BUNDLE = Path(__file__).parent / "fixtures" / "synthetic" / "parsers" / "panorama" / "bundle"
#: Chemin dans l'archive → fixture ; un fichier rattaché par son nom d'hôte, un autre isolé.
FILES = {
    "export/panorama-config.xml": "panorama.xml",
    "export/SN-LOT-0001.xml": "paris_01.xml",
    "export/SN-LOT-0002/running-config.xml": "paris_02.xml",
    "export/site-de-lyon.xml": "lyon_01.xml",
    "export/inconnu.xml": "isole.xml",
}


def archive(files: Mapping[str, bytes]) -> bytes:
    """Archive ``.tgz`` des fichiers donnés."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as target:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            target.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def bundle_files() -> dict[str, bytes]:
    """Contenu de l'archive synthétique complète."""
    return {path: (BUNDLE / fixture).read_bytes() for path, fixture in FILES.items()}


def bundle() -> bytes:
    """Archive synthétique complète, avec un fichier étranger."""
    return archive({**bundle_files(), "export/lisez-moi.txt": b"synthetique"})
