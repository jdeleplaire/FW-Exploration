"""Fixtures des tests d'intégration sur PostgreSQL.

La base est indiquée par ``FWAUDIT_TEST_DATABASE_URL`` ; sans elle, les tests d'intégration sont
ignorés (la CI la fournit toujours). Le schéma est recréé une fois par session de tests ; chaque
test s'exécute dans une transaction annulée à la fin (les « commit » de l'application deviennent des
points de sauvegarde), ce qui isole les tests malgré le journal d'audit en ajout seul.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Environment, Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.engine import make_engine
from fwaudit.db.migrate import upgrade

DATABASE_URL = os.environ.get("FWAUDIT_TEST_DATABASE_URL", "")


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    """Moteur sur une base de test au schéma fraîchement créé par les migrations."""
    if not DATABASE_URL:
        pytest.skip("FWAUDIT_TEST_DATABASE_URL non défini")
    eng = make_engine(DATABASE_URL)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    upgrade(DATABASE_URL)
    yield eng
    eng.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    """Connexion dans une transaction externe annulée en fin de test."""
    with engine.connect() as conn:
        outer = conn.begin()
        yield conn
        outer.rollback()


@pytest.fixture
def session_factory(connection: Connection) -> sessionmaker[Session]:
    """Fabrique de sessions liées à la transaction du test (commit = point de sauvegarde)."""
    return sessionmaker(
        bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
    )


@pytest.fixture
def db(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Session de base de données du test."""
    with session_factory() as session:
        yield session


@pytest.fixture
def clock() -> FixedClock:
    """Horloge figée au 1er juin 2026, 12 h UTC."""
    return FixedClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))


@pytest.fixture
def box() -> SecretBox:
    """Boîte de chiffrement avec une clé de test."""
    return SecretBox(bytes(range(32)))


@pytest.fixture
def settings() -> Settings:
    """Paramètres de test."""
    return Settings(
        env=Environment.TEST,
        database_url=DATABASE_URL or "postgresql+psycopg://x@/x",
        cookie_secure=False,
    )
