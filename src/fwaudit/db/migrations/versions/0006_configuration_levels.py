"""Constats par niveau de configuration : définition suivie, niveau et contextes concernés.

Révision : 0006
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Ajoute les colonnes ; le suivi des constats existants reste rattaché à leur élément."""
    table = "audit_findings"
    op.add_column(table, sa.Column("tracking_id", sa.Text(), nullable=False, server_default=""))
    op.add_column(table, sa.Column("scope_level", sa.String(32), nullable=False, server_default=""))
    op.add_column(table, sa.Column("scope_name", sa.Text(), nullable=False, server_default=""))
    op.add_column(
        table,
        sa.Column("affected", sa.JSON(none_as_null=True), nullable=False, server_default="[]"),
    )
    op.execute("UPDATE audit_findings SET tracking_id = element_id")
    op.drop_index("ix_audit_findings_element", table_name=table)
    op.create_index("ix_audit_findings_tracking", table, ["run_id", "rule_id", "tracking_id"])


def downgrade() -> None:
    """Retire les colonnes ; le suivi des constats hérités reste, sans constat."""
    table = "audit_findings"
    op.drop_index("ix_audit_findings_tracking", table_name=table)
    op.create_index("ix_audit_findings_element", table, ["run_id", "rule_id", "element_id"])
    for column in ("affected", "scope_name", "scope_level", "tracking_id"):
        op.drop_column(table, column)
