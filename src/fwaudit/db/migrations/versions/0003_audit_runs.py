"""Audits d'imports : packs demandés, résultat et synthèse (phase 4).

Révision : 0003
Révision parente : 0002
Créée le : 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _jsonb(name: str, *, nullable: bool = True) -> sa.Column[object]:
    """Colonne JSONB."""
    return sa.Column(name, postgresql.JSONB(astext_type=sa.Text()), nullable=nullable)


def upgrade() -> None:
    """Applique la migration."""
    op.create_table(
        "audit_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("import_id", sa.Integer(), nullable=False),
        sa.Column("requested_by", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        _jsonb("packs", nullable=False),
        _jsonb("result"),
        _jsonb("summary"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("job_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'succeeded', 'failed')", name="ck_audit_runs_status"
        ),
        sa.ForeignKeyConstraint(["import_id"], ["config_imports.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["job_id"], ["jobs.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_runs_import", "audit_runs", ["import_id", "created_at"])


def downgrade() -> None:
    """Annule la migration."""
    op.drop_index("ix_audit_runs_import", table_name="audit_runs")
    op.drop_table("audit_runs")
