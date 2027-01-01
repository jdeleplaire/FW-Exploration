"""Application des migrations de schéma (Alembic piloté depuis Python, sans `alembic.ini`)."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import make_url

from fwaudit.db.engine import make_engine

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def alembic_config(database_url: str) -> Config:
    """Construit la configuration Alembic pour ``database_url``."""
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    # « % » est un caractère spécial de configparser : on le double.
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def is_current(database_url: str) -> bool:
    """Vrai si la base existe et porte la dernière révision du schéma."""
    path = make_url(database_url).database
    if path is None or not Path(path).is_file():
        return False
    engine = make_engine(database_url)
    try:
        with engine.connect() as connection:
            current = MigrationContext.configure(connection).get_current_revision()
    finally:
        engine.dispose()
    return current == ScriptDirectory.from_config(alembic_config(database_url)).get_current_head()


def upgrade(database_url: str, revision: str = "head") -> None:
    """Met le schéma à jour jusqu'à ``revision`` (par défaut la dernière)."""
    command.upgrade(alembic_config(database_url), revision)


def downgrade(database_url: str, revision: str) -> None:
    """Ramène le schéma à ``revision`` (utilisé par le retour arrière des mises à jour)."""
    command.downgrade(alembic_config(database_url), revision)
