"""Chargement et validation de la configuration de l'application.

Sources, par ordre de priorité croissante :
    1. valeurs par défaut (sûres pour la production) ;
    2. fichier TOML (``/etc/fwaudit/fwaudit.toml`` ou chemin donné par ``FWAUDIT_CONFIG``) ;
    3. variables d'environnement ``FWAUDIT_<CLE>``.

Pourquoi pas ``pydantic-settings`` : la bibliothèque standard (``tomllib``, ``os.environ``) et
Pydantic suffisent ; une dépendance de moins.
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
        data_dir: Répertoire des données : base SQLite, fichiers importés chiffrés compris.
        master_key_file: Fichier contenant la clé maîtresse de chiffrement (32 octets, base64).
        tls_enabled: TLS servi par l'application ; obligatoire en production.
        tls_cert_file: Certificat du serveur, chaîne comprise (PEM).
        tls_key_file: Clé privée du certificat (PEM).
        session_idle_minutes: Expiration d'une session après inactivité.
        session_absolute_hours: Durée de vie maximale d'une session.
        cookie_secure: Attribut ``Secure`` des cookies (désactivable uniquement hors production).
        max_config_mb: Taille maximale d'un fichier de configuration importé.
        max_xml_elements: Nombre maximal d'éléments d'un document XML importé.
        max_archive_mb: Taille décompressée maximale d'une archive importée.
        max_archive_files: Nombre maximal d'entrées d'une archive importée.
        max_archive_ratio: Taux de compression maximal d'une archive importée.
        max_archive_kept_mb: Taille cumulée des configurations analysées d'une archive.
        parse_timeout_seconds: Durée maximale de l'analyse d'un fichier.
        rules_dir: Répertoire des packs de règles d'audit (un sous-répertoire par pack).
        weight_critical: Poids, dans le score, d'un contrôle de sévérité critique.
        weight_high: Poids d'un contrôle de sévérité haute.
        weight_medium: Poids d'un contrôle de sévérité moyenne.
        weight_low: Poids d'un contrôle de sévérité basse.
        log_level: Niveau de journalisation technique.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    env: Environment = Environment.PRODUCTION
    data_dir: Path = Path("/data")
    master_key_file: Path = Path("/run/secrets/fwaudit_master_key")
    tls_enabled: bool = True
    tls_cert_file: Path = Path("/run/secrets/fwaudit_tls_cert")
    tls_key_file: Path = Path("/run/secrets/fwaudit_tls_key")
    session_idle_minutes: int = Field(default=15, ge=1, le=480)
    session_absolute_hours: int = Field(default=8, ge=1, le=24)
    cookie_secure: bool = True
    max_config_mb: int = Field(default=64, ge=1, le=1024)
    max_xml_elements: int = Field(default=3_000_000, ge=1000, le=50_000_000)
    max_archive_mb: int = Field(default=2048, ge=1, le=16_384)
    max_archive_files: int = Field(default=50_000, ge=1, le=1_000_000)
    max_archive_ratio: int = Field(default=200, ge=1, le=1000)
    max_archive_kept_mb: int = Field(default=256, ge=1, le=8192)
    parse_timeout_seconds: int = Field(default=300, ge=5, le=3600)
    rules_dir: Path = Path("/opt/fwaudit/rules")
    weight_critical: int = Field(default=10, ge=0, le=1000)
    weight_high: int = Field(default=5, ge=0, le=1000)
    weight_medium: int = Field(default=2, ge=0, le=1000)
    weight_low: int = Field(default=1, ge=0, le=1000)
    log_level: str = "INFO"

    @property
    def database_path(self) -> Path:
        """Fichier de la base SQLite, dans le répertoire de données."""
        return self.data_dir / "fwaudit.db"

    @property
    def database_url(self) -> str:
        """URL SQLAlchemy de la base."""
        return f"sqlite:///{self.database_path}"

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
        if self.env is Environment.PRODUCTION and not (self.cookie_secure and self.tls_enabled):
            msg = "cookie_secure et tls_enabled ne peuvent pas être désactivés en production"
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
