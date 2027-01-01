"""Sauvegarde chiffrée de la base et restauration.

Une sauvegarde est une copie cohérente de la base, prise service en marche, puis chiffrée par blocs
en AES-256-GCM. Sa clé est dérivée de la clé maîtresse et d'un sel propre au fichier : sans la clé
maîtresse, jamais incluse, une sauvegarde est illisible. Chaque bloc authentifie son rang et le
dernier porte une marque : un fichier tronqué, réordonné ou altéré est refusé.

La copie en clair n'existe que le temps de l'opération, dans le volume de la base.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fwaudit.core.crypto import NONCE_BYTES, derive_key
from fwaudit.core.errors import IntegrityError, ValidationError
from fwaudit.db.migrate import known_revisions

MAGIC: Final = b"FWAUDIT-BACKUP-1\n"
SALT_BYTES: Final = 16
TAG_BYTES: Final = 16
CHUNK: Final = 1024 * 1024
SUFFIX: Final = ".fwbackup"
UNREADABLE: Final = "sauvegarde illisible : clé maîtresse différente, fichier altéré ou tronqué"
IN_USE: Final = "la base est utilisée : arrêter les services avant de restaurer"


def _cipher(master_key: bytes, salt: bytes) -> AESGCM:
    return AESGCM(derive_key(master_key, f"backup:{salt.hex()}"))


def _nonce(index: int, *, last: bool) -> bytes:
    return index.to_bytes(NONCE_BYTES - 1, "big") + (b"\x01" if last else b"\x00")


def _blocks(source: BinaryIO, size: int) -> Iterator[tuple[int, bytes, bool]]:
    """Blocs d'un fichier : rang, contenu, dernier."""
    index, current = 0, source.read(size)
    while True:
        following = source.read(size)
        yield index, current, not following
        if not following:
            return
        index, current = index + 1, following


def encrypt(source: BinaryIO, target: BinaryIO, master_key: bytes) -> None:
    """Chiffre ``source`` dans ``target``."""
    salt = os.urandom(SALT_BYTES)
    cipher = _cipher(master_key, salt)
    target.write(MAGIC + salt)
    for index, block, last in _blocks(source, CHUNK):
        target.write(cipher.encrypt(_nonce(index, last=last), block, MAGIC))


def decrypt(source: BinaryIO, target: BinaryIO, master_key: bytes) -> None:
    """Déchiffre ``source`` dans ``target``, à n'utiliser qu'en l'absence d'exception.

    Raises:
        ValidationError: le fichier n'est pas une sauvegarde.
        IntegrityError: mauvaise clé, ou fichier altéré ou tronqué.
    """
    if source.read(len(MAGIC)) != MAGIC:
        msg = "ce fichier n'est pas une sauvegarde de fwaudit"
        raise ValidationError(msg)
    cipher = _cipher(master_key, source.read(SALT_BYTES))
    try:
        for index, block, last in _blocks(source, CHUNK + TAG_BYTES):
            target.write(cipher.decrypt(_nonce(index, last=last), block, MAGIC))
    except (InvalidTag, ValueError) as exc:
        raise IntegrityError(UNREADABLE) from exc


@contextmanager
def _private_file(path: Path) -> Iterator[BinaryIO]:
    """Nouveau fichier en 0600, écrit sur disque en sortie et retiré en cas d'échec."""
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), "w+b") as handle:
        try:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise


def _remove(path: Path) -> None:
    """Retire une base et ses fichiers annexes."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)


def _check(path: Path) -> None:
    """Vérifie la structure d'une base déchiffrée et la version de son schéma.

    Raises:
        IntegrityError: base endommagée.
        ValidationError: schéma inconnu de cette version de l'application.
    """
    try:
        with closing(sqlite3.connect(path)) as database:
            status = database.execute("PRAGMA integrity_check").fetchone()[0]
            revision = database.execute("SELECT version_num FROM alembic_version").fetchone()
    except sqlite3.DatabaseError as exc:
        msg = "sauvegarde déchiffrée, mais la base est endommagée"
        raise IntegrityError(msg) from exc
    if status != "ok":
        msg = "sauvegarde déchiffrée, mais la base est endommagée"
        raise IntegrityError(msg)
    if revision is None or revision[0] not in known_revisions():
        msg = "sauvegarde faite par une version plus récente de l'application"
        raise ValidationError(msg)


def create(database: Path, directory: Path, master_key: bytes, now: datetime) -> Path:
    """Sauvegarde ``database`` dans ``directory``, services en marche.

    Returns:
        Le fichier créé, relu et vérifié.

    Raises:
        ValidationError: base absente.
    """
    if not database.is_file():
        msg = f"base absente : {database}"
        raise ValidationError(msg)
    target = directory / f"fwaudit-{now:%Y%m%dT%H%M%SZ}{SUFFIX}"
    snapshot = database.with_name("sauvegarde.tmp")
    _remove(snapshot)
    try:
        with closing(sqlite3.connect(database)) as live, closing(sqlite3.connect(snapshot)) as copy:
            live.backup(copy)
        with snapshot.open("rb") as source, _private_file(target) as sealed:
            encrypt(source, sealed, master_key)
    finally:
        _remove(snapshot)
    try:
        with opened(target, database.parent, master_key):
            pass
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target


@contextmanager
def opened(backup: Path, workdir: Path, master_key: bytes) -> Iterator[Path]:
    """Base déchiffrée et vérifiée, retirée en sortie si elle n'a pas été déplacée.

    Raises:
        ValidationError: fichier étranger, ou version plus récente.
        IntegrityError: mauvaise clé, fichier altéré ou base endommagée.
    """
    path = workdir / "restauration.tmp"
    _remove(path)
    try:
        with backup.open("rb") as source, _private_file(path) as target:
            decrypt(source, target, master_key)
        _check(path)
        yield path
    finally:
        _remove(path)


def release(database: Path) -> None:
    """Replie le journal WAL d'une base dans son fichier unique.

    Raises:
        ValidationError: un autre processus utilise la base.
    """
    try:
        with closing(sqlite3.connect(database, timeout=0)) as connection:
            mode = connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
    except sqlite3.OperationalError as exc:
        raise ValidationError(IN_USE) from exc
    if mode != "delete":
        raise ValidationError(IN_USE)


def replace(database: Path, restored: Path) -> Path | None:
    """Met ``restored`` à la place de ``database`` ; les services doivent être arrêtés.

    Returns:
        L'emplacement de l'ancienne base, s'il y en avait une.

    Raises:
        ValidationError: la base est utilisée.
    """
    release(restored)
    previous = None
    if database.exists():
        release(database)
        previous = database.with_name(database.name + ".avant-restauration")
        database.replace(previous)
    restored.replace(database)
    return previous
