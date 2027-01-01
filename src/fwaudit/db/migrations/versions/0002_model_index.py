"""Index du modèle neutre : éléments, références et plages d'adresses.

Les imports antérieurs n'ont pas d'index : ils sont à réimporter pour paraître dans les tableaux.

Révision : 0002
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _import_reference() -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(["import_id"], ["config_imports.id"], ondelete="CASCADE")


def upgrade() -> None:
    """Crée les trois tables."""
    op.create_table(
        "model_elements",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("import_id", sa.Integer(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("element_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("device", sa.Text(), nullable=False),
        sa.Column("context", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("name_key", sa.Text(), nullable=False),
        sa.Column("stage", sa.String(length=16), nullable=True),
        sa.Column("origin_level", sa.String(length=32), nullable=True),
        sa.Column("origin_name", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("action", sa.String(length=16), nullable=True),
        sa.Column("search", sa.Text(), nullable=False),
        sa.Column("data", sa.JSON(none_as_null=True), nullable=False),
        _import_reference(),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("import_id", "element_id", name="uq_model_elements_element"),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_model_elements_kind", "model_elements", ["import_id", "kind", "seq"])
    op.create_index("ix_model_elements_name", "model_elements", ["import_id", "name_key"])
    op.create_table(
        "model_references",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("import_id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        _import_reference(),
        sa.PrimaryKeyConstraint("id"),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_model_references_target", "model_references", ["import_id", "target_id"])
    op.create_index("ix_model_references_source", "model_references", ["import_id", "source_id"])
    op.create_table(
        "model_ranges",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("import_id", sa.Integer(), nullable=False),
        sa.Column("element_id", sa.String(length=64), nullable=False),
        sa.Column("family", sa.Integer(), nullable=False),
        sa.Column("first", sa.String(length=32), nullable=False),
        sa.Column("last", sa.String(length=32), nullable=False),
        _import_reference(),
        sa.PrimaryKeyConstraint("id"),
        sqlite_autoincrement=True,
    )
    op.create_index(
        "ix_model_ranges_bounds", "model_ranges", ["import_id", "family", "first", "last"]
    )


def downgrade() -> None:
    """Supprime l'index ; les documents des imports sont conservés."""
    for table in ("model_ranges", "model_references", "model_elements"):
        op.drop_table(table)
