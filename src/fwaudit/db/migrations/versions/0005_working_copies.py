"""Copies de travail : import d'origine, modifications de règles, contexte de chaque élément.

Révision : 0005
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Ajoute la table et les colonnes ; les imports existants restent valables."""
    # Une clé étrangère s'ajoute avec sa colonne, sans reconstruire la table.
    op.execute(
        "ALTER TABLE config_imports ADD COLUMN base_id INTEGER "
        "REFERENCES config_imports (id) ON DELETE CASCADE"
    )
    op.create_index("uq_config_imports_base", "config_imports", ["base_id"], unique=True)
    for table in ("config_imports", "audit_runs"):
        op.add_column(
            table, sa.Column("revision", sa.Integer(), nullable=False, server_default="0")
        )
    op.add_column("model_elements", sa.Column("context_id", sa.String(length=64), nullable=True))
    op.create_table(
        "rule_edits",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("import_id", sa.Integer(), nullable=False),
        sa.Column("batch", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("layer", sa.JSON(none_as_null=True), nullable=False),
        sa.Column("rule_key", sa.String(length=64), nullable=False),
        sa.Column("base_name", sa.Text(), nullable=True),
        sa.Column("rule_name", sa.Text(), nullable=False),
        sa.Column("before", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("after", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("anchor_key", sa.String(length=64), nullable=True),
        sa.Column("anchor_after", sa.Boolean(), nullable=True),
        sa.Column("control", sa.String(length=64), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("undone_at", sa.DateTime(), nullable=True),
        sa.Column("undone_by", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "kind IN ('create', 'update', 'move', 'delete')", name="ck_rule_edits_kind"
        ),
        sa.ForeignKeyConstraint(["import_id"], ["config_imports.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["undone_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_rule_edits_import", "rule_edits", ["import_id", "id"])


def downgrade() -> None:
    """Supprime les copies de travail, la table et les colonnes."""
    op.execute("DELETE FROM config_imports WHERE base_id IS NOT NULL")
    op.drop_index("ix_rule_edits_import", table_name="rule_edits")
    op.drop_table("rule_edits")
    op.drop_column("model_elements", "context_id")
    op.drop_column("audit_runs", "revision")
    op.drop_column("config_imports", "revision")
    op.drop_index("uq_config_imports_base", table_name="config_imports")
    op.execute("ALTER TABLE config_imports DROP COLUMN base_id")
