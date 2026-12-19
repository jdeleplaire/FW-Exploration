"""Fabrique de l'application pour Uvicorn : configuration et clé maîtresse lues au démarrage."""

from __future__ import annotations

from fastapi import FastAPI

from fwaudit.core.config import load_settings
from fwaudit.core.crypto import SecretBox, load_master_key
from fwaudit.core.logging import configure_logging
from fwaudit.db.engine import make_engine, make_session_factory
from fwaudit.web.app import create_app


def build_app() -> FastAPI:
    """Construit l'application de production (échoue tôt si la configuration est invalide)."""
    settings = load_settings()
    configure_logging(settings.log_level)
    box = SecretBox(load_master_key(settings.master_key_file))
    factory = make_session_factory(make_engine(settings.database_url))
    return create_app(settings, factory, box)
