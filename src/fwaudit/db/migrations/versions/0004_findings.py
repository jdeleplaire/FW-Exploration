"""Constats en lignes, suivi des constats et statut des contrôles d'une analyse.

Révision : 0004
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Crée les tables et la colonne ; les analyses existantes sont à relancer."""
    op.add_column("audit_runs", sa.Column("controls", sa.JSON(none_as_null=True), nullable=True))
    op.create_table(
        "audit_findings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("element_id", sa.Text(), nullable=False),
        sa.Column("element_name", sa.Text(), nullable=False),
        sa.Column("device", sa.Text(), nullable=False),
        sa.Column("context", sa.Text(), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("search", sa.Text(), nullable=False),
        sa.Column("detail", sa.JSON(none_as_null=True), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["audit_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_audit_findings_run", "audit_findings", ["run_id", "seq"])
    op.create_index(
        "ix_audit_findings_element", "audit_findings", ["run_id", "rule_id", "element_id"]
    )
    op.create_table(
        "finding_tracking",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("element_id", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("exception_until", sa.Date(), nullable=True),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "status IN ('todo', 'in_progress', 'fixed', 'exception')",
            name="ck_finding_tracking_status",
        ),
        sa.CheckConstraint(
            "status != 'exception' OR (justification != '' AND exception_until IS NOT NULL)",
            name="ck_finding_tracking_exception",
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project_id", "rule_id", "element_id", name="uq_finding_tracking_target"
        ),
        sqlite_autoincrement=True,
    )


def downgrade() -> None:
    """Supprime les tables et la colonne."""
    op.drop_table("finding_tracking")
    op.drop_index("ix_audit_findings_element", table_name="audit_findings")
    op.drop_index("ix_audit_findings_run", table_name="audit_findings")
    op.drop_table("audit_findings")
    op.drop_column("audit_runs", "controls")
