"""Fixtures des tests d'intégration sur une base SQLite temporaire.

Le schéma est créé une fois par session de tests, par les migrations ; chaque test s'exécute dans
une transaction annulée à la fin (les « commit » de l'application deviennent des points de
sauvegarde), ce qui isole les tests malgré le journal d'audit en ajout seul.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Environment, Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.db.engine import make_engine
from fwaudit.db.migrate import upgrade
from fwaudit.db.models import Project
from fwaudit.web.app import create_app

PROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork"}
_process_events: list[str] = []
# Les points d'audit de Python voient tout lancement de processus, bibliothèques comprises.
sys.addaudithook(
    lambda name, _args: _process_events.append(name) if name in PROCESS_EVENTS else None
)
RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


@pytest.fixture(autouse=True)
def no_process_launched() -> Iterator[None]:
    """Échoue si l'application lance un processus pendant un test."""
    _process_events.clear()
    yield
    assert _process_events == []


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Répertoire de données de la session de tests."""
    return tmp_path_factory.mktemp("data")


@pytest.fixture(scope="session")
def engine(data_dir: Path) -> Iterator[Engine]:
    """Moteur sur une base au schéma créé par les migrations."""
    url = f"sqlite:///{data_dir / 'fwaudit.db'}"
    upgrade(url)
    eng = make_engine(url)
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
def settings(data_dir: Path) -> Settings:
    """Paramètres de test."""
    return Settings(
        env=Environment.TEST,
        data_dir=data_dir,
        tls_enabled=False,
        cookie_secure=False,
        rules_dir=RULES_DIR,
    )


def project(db: Session, name: str) -> Project:
    """Crée un projet."""
    row = Project(
        name=name,
        name_key=name.casefold(),
        technology="paloalto",
        created_at=datetime(2026, 5, 1, tzinfo=UTC),
    )
    db.add(row)
    db.flush()
    return row


@pytest.fixture
def projects(db: Session) -> dict[str, Project]:
    """Deux projets."""
    return {"a": project(db, "Projet A"), "b": project(db, "Projet B")}


@pytest.fixture
def client(
    session_factory: sessionmaker[Session], settings: Settings, box: SecretBox, clock: FixedClock
) -> Iterator[TestClient]:
    """Client HTTP de l'application (taille d'import limitée à 1 Mio)."""
    small = settings.model_copy(update={"max_config_mb": 1})
    app = create_app(small, session_factory, box, clock)
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client
