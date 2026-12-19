"""Imports de configurations : original chiffré, NIR, rapport d'analyse (phase 3).

Révision : 0002
Révision parente : 0001
Créée le : 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _jsonb(name: str) -> sa.Column[object]:
    """Colonne JSONB facultative."""
    return sa.Column(name, postgresql.JSONB(astext_type=sa.Text()), nullable=True)


def upgrade() -> None:
    """Applique la migration."""
    op.create_table(
        "config_imports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("perimeter_id", sa.Integer(), nullable=False),
        sa.Column("uploaded_by", sa.Integer(), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("original", sa.LargeBinary(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("parser", sa.String(length=64), nullable=False),
        sa.Column("parser_version", sa.String(length=32), nullable=True),
        sa.Column("vendor", sa.String(length=32), nullable=True),
        _jsonb("document"),
        _jsonb("report"),
        _jsonb("stats"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("job_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'succeeded', 'failed')", name="ck_config_imports_status"
        ),
        sa.ForeignKeyConstraint(["perimeter_id"], ["perimeters.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["job_id"], ["jobs.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_config_imports_perimeter", "config_imports", ["perimeter_id", "created_at"])


def downgrade() -> None:
    """Annule la migration."""
    op.drop_index("ix_config_imports_perimeter", table_name="config_imports")
    op.drop_table("config_imports")
