"""Lecture bornée des exports de console : archive ``.tar.gz`` ou document JSON (ADR-0008).

L'archive est hostile par hypothèse : elle est lue **en mémoire**, sans rien écrire sur disque, avec
des bornes sur le nombre de fichiers, la taille décompressée et le taux de compression. Liens,
fichiers spéciaux et chemins sortant de l'archive sont refusés.
"""

from __future__ import annotations

import io
import json
import tarfile
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.secrets import make_secret_ref, marker

GZIP_MAGIC: Final = b"\x1f\x8b"
TAR_MAGIC: Final = b"ustar"
TAR_MAGIC_OFFSET: Final = 257
MAX_FILES: Final = 5000
MAX_TOTAL_BYTES: Final = 256 * 1024 * 1024
MAX_RATIO: Final = 200
# Une petite archive très répétitive (JSON indenté) peut dépasser le taux sans être piégée.
RATIO_FREE_BYTES: Final = 16 * 1024 * 1024
CHUNK: Final = 1024 * 1024


@dataclass(frozen=True)
class JsonFile:
    """Document JSON lu.

    Attributes:
        name: chemin dans l'archive, ou nom du fichier importé.
        value: contenu, secrets déjà masqués.
    """

    name: str
    value: Any


@dataclass
class Bundle:
    """Contenu exploitable d'un import.

    Attributes:
        files: documents JSON.
        ignored: fichiers de l'archive qui ne sont pas du JSON (pages HTML, journaux).
    """

    files: list[JsonFile] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)


def is_archive(data: bytes) -> bool:
    """Vrai si ``data`` est une archive gzip ou tar."""
    end = TAR_MAGIC_OFFSET + len(TAR_MAGIC)
    return data.startswith(GZIP_MAGIC) or data[TAR_MAGIC_OFFSET:end] == TAR_MAGIC


def load(data: bytes, filename: str, key: bytes, secrets: Mapping[str, str]) -> Bundle:
    """Charge les documents JSON d'une archive ou d'un fichier.

    Args:
        data: contenu importé.
        filename: nom du fichier importé.
        key: clé d'empreinte des secrets.
        secrets: champs secrets du format, et nature de chacun.

    Raises:
        ValidationError: archive piégée ou illisible, JSON invalide.
    """
    if not is_archive(data):
        return Bundle(files=[JsonFile(filename, _json(data, filename, key, secrets))])
    raw = content_of(data)
    bundle = Bundle()
    for name, content in _members(raw):
        if name.lower().endswith(".json"):
            bundle.files.append(JsonFile(name, _json(content, name, key, secrets)))
        else:
            bundle.ignored.append(name)
    if not bundle.files:
        msg = "archive sans document JSON : exportez la politique par l'API de la console"
        raise ValidationError(msg)
    return bundle


def content_of(data: bytes) -> bytes:
    """Contenu décompressé d'une archive, ou ``data`` tel quel.

    Raises:
        ValidationError: archive piégée ou illisible.
    """
    return _gunzip(data) if data.startswith(GZIP_MAGIC) else data


def _gunzip(data: bytes) -> bytes:
    """Décompresse en flux, sans jamais dépasser les bornes."""
    limit = min(MAX_TOTAL_BYTES, max(RATIO_FREE_BYTES, len(data) * MAX_RATIO))
    engine = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
    output = io.BytesIO()
    pending = data
    try:
        while not engine.eof:
            chunk = engine.decompress(pending, CHUNK)
            pending = engine.unconsumed_tail
            output.write(chunk)
            if output.tell() > limit:
                msg = "archive refusée : taille décompressée ou taux de compression excessif"
                raise ValidationError(msg)
            if not chunk and not pending:
                msg = "archive tronquée"
                raise ValidationError(msg)
    except zlib.error as error:
        msg = "archive gzip illisible"
        raise ValidationError(msg) from error
    return output.getvalue()


def _members(raw: bytes) -> list[tuple[str, bytes]]:
    """Fichiers réguliers d'une archive tar, après contrôle de chaque entrée."""
    found: list[tuple[str, bytes]] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for count, member in enumerate(archive, start=1):
                _check_member(member, count)
                stream = archive.extractfile(member) if member.isreg() else None
                if stream is not None:
                    found.append((member.name, stream.read()))
    except (tarfile.TarError, EOFError, ValueError, OverflowError) as error:
        msg = "archive tar illisible"
        raise ValidationError(msg) from error
    return found


def _check_member(member: tarfile.TarInfo, count: int) -> None:
    """Refuse une entrée dangereuse (lien, périphérique, chemin sortant, nombre excessif)."""
    path = PurePosixPath(member.name.replace("\\", "/"))
    if count > MAX_FILES:
        msg = f"archive refusée : plus de {MAX_FILES} entrées"
        raise ValidationError(msg)
    if not (member.isreg() or member.isdir()):
        msg = "archive refusée : lien ou fichier spécial"
        raise ValidationError(msg)
    if path.is_absolute() or ".." in path.parts:
        msg = "archive refusée : chemin sortant de l'archive"
        raise ValidationError(msg)
    if member.size > MAX_TOTAL_BYTES or member.issparse():
        msg = "archive refusée : fichier trop volumineux ou creux"
        raise ValidationError(msg)


def _json(content: bytes, name: str, key: bytes, secrets: Mapping[str, str]) -> Any:
    """Document JSON, secrets masqués."""
    try:
        value = json.loads(content.decode("utf-8-sig"), parse_constant=_no_constant)
        return mask(value, key, "", secrets)
    except (ValueError, RecursionError) as error:
        msg = f"JSON invalide : {name[:200]}"
        raise ValidationError(msg) from error


def _no_constant(name: str) -> None:
    """Refuse ``NaN`` et ``Infinity``, absents de la norme JSON."""
    msg = f"constante JSON non standard : {name}"
    raise ValueError(msg)


def _clean(text: str) -> str:
    """Remplace les demi-codets isolés, non représentables en UTF-8."""
    return text.encode("utf-8", "replace").decode("utf-8")


def mask(value: Any, key: bytes, location: str, secrets: Mapping[str, str]) -> Any:
    """Copie de ``value`` où chaque secret est remplacé par un marqueur non réversible."""
    if isinstance(value, list):
        return [mask(item, key, location, secrets) for item in value]
    if isinstance(value, str):
        return _clean(value)
    if not isinstance(value, dict):
        return value
    result: dict[str, Any] = {}
    for raw_name, item in value.items():
        name = _clean(raw_name)
        kind = secrets.get(name)
        if kind is not None and isinstance(item, str) and item:
            result[name] = marker(make_secret_ref(key, kind, f"{location}/{name}", item))
        else:
            result[name] = mask(item, key, f"{location}/{name}", secrets)
    return result
