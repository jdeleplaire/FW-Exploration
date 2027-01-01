"""Création du moteur SQLAlchemy (SQLite) et des sessions de base de données.

SQLite n'accepte qu'un écrivain à la fois. Chaque transaction prend donc son verrou d'écriture dès
le début (``BEGIN IMMEDIATE``) : pas d'échec tardif en passant de la lecture à l'écriture, et deux
transactions ne peuvent pas lire le même dernier événement du journal. Une transaction doit rester
courte : le worker n'en garde aucune ouverte pendant une analyse.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Connection, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

BUSY_TIMEOUT_MS = 30_000


def _configure(connection: Any, _record: object) -> None:
    """Règle chaque connexion : WAL, clés étrangères, attente du verrou, effacement réel."""
    connection.isolation_level = None  # « BEGIN » est émis par SQLAlchemy, pas par sqlite3
    cursor = connection.cursor()
    for pragma in (
        f"busy_timeout={BUSY_TIMEOUT_MS}",
        "journal_mode=WAL",
        "synchronous=FULL",
        "foreign_keys=ON",
        "secure_delete=ON",
        "trusted_schema=OFF",
    ):
        cursor.execute(f"PRAGMA {pragma}")
    cursor.close()


def _begin(connection: Connection) -> None:
    """Prend le verrou d'écriture dès l'ouverture de la transaction."""
    connection.exec_driver_sql("BEGIN IMMEDIATE")


def make_engine(database_url: str) -> Engine:
    """Crée le moteur SQLite.

    Args:
        database_url: URL ``sqlite:///chemin``.
    """
    engine = create_engine(database_url)
    event.listen(engine, "connect", _configure)
    event.listen(engine, "begin", _begin)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Crée la fabrique de sessions (pas d'expiration à la validation : objets lisibles après)."""
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def transaction(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Ouvre une session dans une transaction : validée en sortie normale, annulée sur exception."""
    with factory() as session, session.begin():
        yield session
