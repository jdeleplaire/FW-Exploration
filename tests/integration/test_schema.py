"""Cohérence entre les modèles ORM et le schéma produit par les migrations Alembic."""

from __future__ import annotations

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect

from fwaudit.db.models import Base

pytestmark = pytest.mark.integration
# Index d'expression ``lower(username)`` créé par la migration 0001 : Alembic ne sait pas comparer
# les index fonctionnels au modèle, il est donc vérifié à part ci-dessous.
EXPRESSION_INDEXES = {"uq_users_username_lower"}


def test_migrations_match_models(engine: Engine) -> None:
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
        indexes = {i["name"] for i in inspect(conn).get_indexes("users")}
    assert indexes >= EXPRESSION_INDEXES
    remaining = [
        d for d in diff if not (d[0] == "remove_index" and d[1].name in EXPRESSION_INDEXES)
    ]
    assert remaining == []
