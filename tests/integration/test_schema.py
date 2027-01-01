"""Cohérence entre les modèles ORM et le schéma produit par les migrations Alembic."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, text
from sqlalchemy.dialects import sqlite
from sqlalchemy.exc import OperationalError

from fwaudit.db.migrate import downgrade, is_current, upgrade
from fwaudit.db.models import Base, UtcDateTime

pytestmark = pytest.mark.integration


@pytest.mark.filterwarnings("ignore:autogenerate skipping:UserWarning")
@pytest.mark.filterwarnings("ignore:Skipped unsupported reflection")
def test_migrations_match_models(engine: Engine) -> None:
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        # Index d'expression : Alembic ne sait pas le comparer sous SQLite.
        names = set(conn.scalars(text("SELECT name FROM sqlite_master")))
        keys = conn.execute(text("PRAGMA foreign_key_list(config_imports)")).mappings().all()
    # SQLAlchemy ne relit pas ON DELETE d'une clé déclarée avec sa colonne : vérifiée dans SQLite.
    copies = [d for d in diff if d[0] in {"add_fk", "remove_fk"} and "base_id" in d[1].column_keys]
    assert [d for d in diff if d not in copies] == []
    (base,) = [k for k in keys if k["from"] == "base_id"]
    assert (base["table"], base["to"], base["on_delete"]) == ("config_imports", "id", "CASCADE")
    assert "uq_users_username_lower" in names


def test_connections_are_hardened(engine: Engine) -> None:
    expected = {"journal_mode": "wal", "foreign_keys": 1, "secure_delete": 1, "trusted_schema": 0}
    with engine.connect() as conn:
        found = {name: conn.scalar(text(f"PRAGMA {name}")) for name in expected}
        assert conn.scalar(text("PRAGMA integrity_check")) == "ok"
    assert found == expected


def test_upgrade_downgrade_and_currency(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'x.db'}"
    assert not is_current(url)
    upgrade(url)
    assert is_current(url)
    upgrade(url)  # idempotent
    downgrade(url, "base")
    assert not is_current(url)


def test_naive_datetime_is_refused() -> None:
    with pytest.raises(ValueError, match="fuseau"):
        UtcDateTime().process_bind_param(datetime(2026, 1, 1), sqlite.dialect())


def test_writers_wait_for_each_other(engine: Engine) -> None:
    """Le verrou d'écriture est pris dès le début : un second écrivain échoue s'il n'attend pas."""
    with engine.connect() as first, engine.connect() as second:
        second.exec_driver_sql("PRAGMA busy_timeout=0")
        second.rollback()
        with first.begin(), pytest.raises(OperationalError, match="locked"):
            second.execute(text("SELECT 1"))
        second.invalidate()
