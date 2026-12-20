"""Chargement et validation de la configuration de l'application.

Sources, par ordre de priorité croissante :
    1. valeurs par défaut (sûres pour la production) ;
    2. fichier TOML (``/etc/fwaudit/fwaudit.toml`` ou chemin donné par ``FWAUDIT_CONFIG``) ;
    3. variables d'environnement ``FWAUDIT_<CLE>``.

Pourquoi pas ``pydantic-settings`` : la bibliothèque standard (``tomllib``, ``os.environ``) et
Pydantic suffisent ; une dépendance de moins (ADR-0002).
"""

from __future__ import annotations

import os
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from fwaudit.core.errors import ConfigurationError

DEFAULT_CONFIG_PATH = Path("/etc/fwaudit/fwaudit.toml")
ENV_PREFIX = "FWAUDIT_"


class Environment(StrEnum):
    """Environnement d'exécution."""

    PRODUCTION = "production"
    DEVELOPMENT = "development"
    TEST = "test"


class Settings(BaseModel):
    """Paramètres de l'application, validés au démarrage.

    Attributes:
        env: Environnement d'exécution ; ``production`` impose des contrôles supplémentaires.
        database_url: URL SQLAlchemy de la base PostgreSQL (pilote ``psycopg``).
        data_dir: Répertoire des données applicatives (fichiers importés, exports).
        master_key_file: Fichier contenant la clé maîtresse de chiffrement (32 octets, base64).
        session_idle_minutes: Expiration d'une session après inactivité.
        session_absolute_hours: Durée de vie maximale d'une session.
        cookie_secure: Attribut ``Secure`` des cookies (désactivable uniquement hors production).
        max_upload_mb: Taille maximale d'un fichier téléversé.
        max_config_mb: Taille maximale d'un fichier de configuration importé.
        parse_timeout_seconds: Durée maximale (temps réel et CPU) de l'analyse isolée d'un fichier.
        parse_memory_mb: Mémoire virtuelle maximale du sous-processus d'analyse.
        rules_dir: Répertoire des packs de règles d'audit (un sous-répertoire par pack).
        log_level: Niveau de journalisation technique.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    env: Environment = Environment.PRODUCTION
    database_url: str = "postgresql+psycopg://fwaudit@/fwaudit"
    data_dir: Path = Path("/var/lib/fwaudit")
    master_key_file: Path = Path("/etc/fwaudit/master.key")
    session_idle_minutes: int = Field(default=15, ge=1, le=480)
    session_absolute_hours: int = Field(default=8, ge=1, le=24)
    cookie_secure: bool = True
    max_upload_mb: int = Field(default=512, ge=1, le=102_400)
    max_config_mb: int = Field(default=64, ge=1, le=1024)
    parse_timeout_seconds: int = Field(default=300, ge=5, le=3600)
    parse_memory_mb: int = Field(default=2048, ge=256, le=65_536)
    rules_dir: Path = Path("/opt/fwaudit/rules")
    log_level: str = "INFO"

    @field_validator("database_url")
    @classmethod
    def _postgresql_only(cls, value: str) -> str:
        """Refuse toute base autre que PostgreSQL avec le pilote psycopg 3."""
        if not value.startswith("postgresql+psycopg://"):
            msg = "database_url doit commencer par postgresql+psycopg://"
            raise ValueError(msg)
        return value

    @field_validator("log_level")
    @classmethod
    def _known_level(cls, value: str) -> str:
        """Normalise et valide le niveau de journalisation."""
        level = value.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            msg = f"log_level inconnu : {value}"
            raise ValueError(msg)
        return level

    def check_production_safety(self) -> None:
        """Vérifie les invariants de sécurité propres à la production.

        Raises:
            ConfigurationError: si un paramètre affaiblit la sécurité en production.
        """
        if self.env is Environment.PRODUCTION and not self.cookie_secure:
            msg = "cookie_secure ne peut pas être désactivé en production"
            raise ConfigurationError(msg)


def _read_toml(path: Path) -> dict[str, Any]:
    """Lit le fichier TOML de configuration s'il existe ; retourne un dictionnaire vide sinon."""
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        msg = f"fichier de configuration invalide : {path}"
        raise ConfigurationError(msg) from exc


def _read_env(environ: dict[str, str]) -> dict[str, str]:
    """Extrait les variables ``FWAUDIT_*`` connues des paramètres (les autres sont ignorées)."""
    known = set(Settings.model_fields)
    values: dict[str, str] = {}
    for key, value in environ.items():
        if key.startswith(ENV_PREFIX):
            name = key.removeprefix(ENV_PREFIX).lower()
            if name in known:
                values[name] = value
    return values


def load_settings(environ: dict[str, str] | None = None) -> Settings:
    """Construit les paramètres à partir du fichier TOML puis de l'environnement.

    Args:
        environ: Variables d'environnement à utiliser (par défaut ``os.environ``).

    Returns:
        Les paramètres validés.

    Raises:
        ConfigurationError: si la configuration est invalide.
    """
    env = dict(os.environ if environ is None else environ)
    config_path = Path(env.get("FWAUDIT_CONFIG", str(DEFAULT_CONFIG_PATH)))
    merged: dict[str, Any] = {**_read_toml(config_path), **_read_env(env)}
    try:
        settings = Settings.model_validate(merged)
    except ValidationError as exc:
        msg = f"configuration invalide : {exc}"
        raise ConfigurationError(msg) from exc
    settings.check_production_safety()
    return settings
