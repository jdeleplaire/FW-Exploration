"""${message}

Révision : ${up_revision}
Révision parente : ${down_revision | comma,n}
Créée le : ${create_date}
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
${imports if imports else ""}
revision: str = ${repr(up_revision)}
down_revision: str | None = ${repr(down_revision)}
branch_labels: str | Sequence[str] | None = ${repr(branch_labels)}
depends_on: str | Sequence[str] | None = ${repr(depends_on)}


def upgrade() -> None:
    """Applique la migration."""
    ${upgrades if upgrades else "pass"}


def downgrade() -> None:
    """Annule la migration."""
    ${downgrades if downgrades else "pass"}
