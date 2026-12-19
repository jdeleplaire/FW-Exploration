"""Création du moteur SQLAlchemy et des sessions de base de données."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker


def make_engine(database_url: str) -> Engine:
    """Crée le moteur PostgreSQL (psycopg 3) avec vérification des connexions du pool.

    Args:
        database_url: URL ``postgresql+psycopg://…``.
    """
    return create_engine(database_url, pool_pre_ping=True, future=True)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Crée la fabrique de sessions (pas d'expiration à la validation : objets lisibles après)."""
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def transaction(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Ouvre une session dans une transaction : validée en sortie normale, annulée sur exception."""
    with factory() as session, session.begin():
        yield session
