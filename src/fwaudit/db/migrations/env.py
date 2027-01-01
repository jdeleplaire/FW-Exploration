"""Environnement Alembic : migrations exécutées en ligne, sur la connexion fournie par fwaudit."""

from alembic import context

from fwaudit.db.engine import make_engine
from fwaudit.db.models import Base

config = context.config
target_metadata = Base.metadata


def run_migrations_online() -> None:
    """Applique les migrations en utilisant ``sqlalchemy.url`` de la configuration Alembic."""
    engine = make_engine(str(config.get_main_option("sqlalchemy.url")))
    with engine.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata, transactional_ddl=True
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():  # pragma: no cover - mode hors ligne d'Alembic non utilisé
    msg = "le mode SQL hors ligne d'Alembic n'est pas pris en charge"
    raise RuntimeError(msg)
run_migrations_online()
