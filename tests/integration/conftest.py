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
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, text
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Environment, Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.engine import make_engine
from fwaudit.db.migrate import upgrade
from fwaudit.db.models import Perimeter
from fwaudit.web.app import create_app

DATABASE_URL = os.environ.get("FWAUDIT_TEST_DATABASE_URL", "")
RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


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
        rules_dir=RULES_DIR,
    )


def perimeter(db: Session, name: str, parent: Perimeter | None = None) -> Perimeter:
    """Crée un périmètre (client, site ou projet selon le parent) avec son chemin matérialisé."""
    kinds = {None: "client", "client": "site", "site": "project"}
    row = Perimeter(
        kind=kinds[parent.kind if parent else None],
        name=name,
        parent_id=parent.id if parent else None,
        path="/en-cours-" + name,  # provisoire : le chemin dépend de l'id
    )
    db.add(row)
    db.flush()
    row.path = (parent.path if parent else "/") + f"{row.id}/"
    db.flush()
    return row


@pytest.fixture
def tree(db: Session) -> dict[str, Perimeter]:
    """Deux clients, dont l'un avec un site."""
    client_a = perimeter(db, "Client A")
    return {
        "a": client_a,
        "a_site": perimeter(db, "Site A1", client_a),
        "b": perimeter(db, "Client B"),
    }


@pytest.fixture
def client(
    session_factory: sessionmaker[Session], settings: Settings, box: SecretBox, clock: FixedClock
) -> Iterator[TestClient]:
    """Client HTTP de l'application (taille d'import limitée à 1 Mio)."""
    small = settings.model_copy(update={"max_config_mb": 1})
    app = create_app(small, session_factory, box, clock)
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client
