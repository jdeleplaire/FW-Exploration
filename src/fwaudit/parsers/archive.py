"""Lecture bornée des archives ``.tar.gz`` et des exports JSON.

L'archive est hostile par hypothèse : elle est lue **en mémoire**, sans rien écrire sur disque, avec
des bornes sur le nombre de fichiers, la taille décompressée et le taux de compression. Liens,
fichiers spéciaux et chemins sortant de l'archive sont refusés.
"""

from __future__ import annotations

import io
import json
import tarfile
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Final, Self, cast

from fwaudit.core.deadline import check_deadline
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


# Une entrée d'extension tar (nom long, attributs PAX) est lue d'un bloc par la bibliothèque.
MAX_HEADER_BYTES: Final = 1024 * 1024
_EXTENSIONS: Final = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    }
)


@dataclass(frozen=True)
class ArchiveLimits:
    """Bornes de lecture d'une archive volumineuse, lue en flux.

    Attributes:
        max_bytes: octets décompressés au plus, fichiers ignorés compris.
        max_files: entrées au plus.
        max_ratio: taux de compression maximal.
        max_kept_bytes: octets conservés en mémoire au plus, tous fichiers retenus confondus.
    """

    max_bytes: int = 2048 * 1024 * 1024
    max_files: int = 50_000
    max_ratio: int = MAX_RATIO
    max_kept_bytes: int = MAX_TOTAL_BYTES


@dataclass
class Selection:
    """Fichiers retenus d'une archive.

    Attributes:
        files: contenu des fichiers retenus, par chemin.
        skipped: liens et fichiers spéciaux, jamais suivis ni lus.
        rejected: fichiers lus dont le contenu n'est pas celui recherché.
        count: nombre d'entrées de l'archive.
    """

    files: dict[str, bytes] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)
    count: int = 0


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


class _Inflater(io.RawIOBase):
    """Flux décompressé, borné en taille et en taux, sans tout garder en mémoire."""

    def __init__(self, data: bytes, limits: ArchiveLimits) -> None:
        """Prépare la lecture de ``data`` (gzip ou tar brut)."""
        super().__init__()
        self._engine = (
            zlib.decompressobj(wbits=zlib.MAX_WBITS | 16) if data.startswith(GZIP_MAGIC) else None
        )
        self._pending = memoryview(data)
        self._limit = min(limits.max_bytes, max(RATIO_FREE_BYTES, len(data) * limits.max_ratio))
        self._total = 0

    def readable(self) -> bool:
        """Le flux est lisible."""
        return True

    def read(self, size: int = -1) -> bytes:
        """Au plus ``size`` octets ; vide à la fin du flux.

        Raises:
            ValidationError: borne dépassée, flux tronqué ou illisible.
        """
        check_deadline()
        wanted = CHUNK if size < 0 else min(size, CHUNK)
        block = self._raw(wanted) if self._engine is None else self._inflate(wanted)
        self._total += len(block)
        if self._total > self._limit:
            msg = "archive refusée : taille décompressée ou taux de compression excessif"
            raise ValidationError(msg)
        return block

    def _raw(self, size: int) -> bytes:
        block = bytes(self._pending[:size])
        self._pending = self._pending[size:]
        return block

    def _inflate(self, size: int) -> bytes:
        engine = self._engine
        while engine is not None and not engine.eof:
            source = engine.unconsumed_tail or self._raw(CHUNK)
            try:
                block = engine.decompress(source, size)
            except zlib.error as error:
                msg = "archive gzip illisible"
                raise ValidationError(msg) from error
            if block:
                return block
            if not source:
                msg = "archive tronquée"
                raise ValidationError(msg)
        return b""


class _BoundedInfo(tarfile.TarInfo):
    """En-tête tar qui refuse une extension géante avant que la bibliothèque ne la lise."""

    def _proc_member(self, archive: tarfile.TarFile) -> Self:
        """Traite l'en-tête ; point d'extension désigné par la bibliothèque.

        Raises:
            ValidationError: extension plus grande que :data:`MAX_HEADER_BYTES`.
        """
        if self.type in _EXTENSIONS and self.size > MAX_HEADER_BYTES:
            msg = "archive refusée : en-tête d'extension trop volumineux"
            raise ValidationError(msg)
        return cast("Self", super()._proc_member(archive))  # type: ignore[misc]


def select(
    data: bytes,
    wanted: Callable[[str], bool],
    limits: ArchiveLimits,
    accept: Callable[[bytes], bool] | None = None,
) -> Selection:
    """Lit en flux les fichiers d'une archive que ``wanted`` retient, sans rien écrire.

    ``accept`` juge ensuite le contenu : un fichier qu'il refuse est oublié et listé.

    Liens et fichiers spéciaux sont ignorés et listés : rien n'est jamais suivi. Un chemin sortant
    de l'archive la fait refuser.

    Raises:
        ValidationError: archive piégée ou illisible.
    """
    selection = Selection()
    source = _Inflater(data, limits)
    kept = 0
    try:
        # « stream » : aucune entrée lue n'est gardée en mémoire (absent de typeshed).
        with tarfile.open(  # type: ignore[call-overload]
            fileobj=source, mode="r|", tarinfo=_BoundedInfo, stream=True
        ) as archive:
            for member in archive:
                selection.count += 1
                _check_name(member, selection.count, limits.max_files)
                if member.isdir():
                    continue
                if not member.isreg() or member.issparse():
                    selection.skipped.append(member.name)
                    continue
                if not wanted(member.name):
                    continue
                if kept + member.size > limits.max_kept_bytes:
                    msg = (
                        "archive refusée : fichiers à analyser trop volumineux (plus de "
                        f"{limits.max_kept_bytes // CHUNK} Mio, réglage max_archive_kept_mb)"
                    )
                    raise ValidationError(msg)
                content = _content(archive, member)
                if accept is not None and not accept(content):
                    selection.rejected.append(member.name)
                    continue
                kept += member.size
                selection.files.setdefault(member.name, content)
        while source.read():  # jusqu'au bout : troncature et somme de contrôle vérifiées
            pass
    except (tarfile.TarError, EOFError, ValueError, OverflowError, RecursionError) as error:
        msg = "archive tar illisible"
        raise ValidationError(msg) from error
    return selection


def _content(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    stream = archive.extractfile(member)
    return stream.read() if stream is not None else b""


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
    if not (member.isreg() or member.isdir()):
        msg = "archive refusée : lien ou fichier spécial"
        raise ValidationError(msg)
    _check_name(member, count, MAX_FILES)
    if member.size > MAX_TOTAL_BYTES or member.issparse():
        msg = "archive refusée : fichier trop volumineux ou creux"
        raise ValidationError(msg)


def _check_name(member: tarfile.TarInfo, count: int, max_files: int) -> None:
    """Refuse un chemin sortant de l'archive ou un nombre excessif d'entrées."""
    path = PurePosixPath(member.name.replace("\\", "/"))
    if count > max_files:
        msg = f"archive refusée : plus de {max_files} entrées"
        raise ValidationError(msg)
    if path.is_absolute() or ".." in path.parts:
        msg = "archive refusée : chemin sortant de l'archive"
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
