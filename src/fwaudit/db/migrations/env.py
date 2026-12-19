"""Environnement Alembic : migrations exécutées en ligne, sur la connexion fournie par fwaudit."""

from alembic import context
from sqlalchemy import engine_from_config, pool

from fwaudit.db.models import Base

config = context.config
target_metadata = Base.metadata


def run_migrations_online() -> None:
    """Applique les migrations en utilisant ``sqlalchemy.url`` de la configuration Alembic."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():  # pragma: no cover - mode hors ligne d'Alembic non utilisé
    msg = "le mode SQL hors ligne d'Alembic n'est pas pris en charge"
    raise RuntimeError(msg)
run_migrations_online()
