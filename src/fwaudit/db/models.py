"""Modèles ORM (SQLAlchemy 2) du socle : périmètres, utilisateurs, rôles, sessions, journal, tâches.

Conventions :
    * horodatages toujours ``timestamptz`` (UTC) ;
    * aucun secret en clair : empreinte Argon2id pour les mots de passe, empreinte SHA-256 pour les
      jetons de session, chiffré AES-GCM pour les secrets TOTP ;
    * la table ``audit_events`` est protégée en écriture par un déclencheur (voir la migration).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Classe de base des modèles ORM."""

    type_annotation_map = {dict[str, Any]: JSONB, datetime: DateTime(timezone=True)}  # noqa: RUF012


class Perimeter(Base):
    """Nœud de la hiérarchie de cloisonnement client > site > projet."""

    __tablename__ = "perimeters"
    __table_args__ = (
        UniqueConstraint("parent_id", "name", name="uq_perimeters_parent_name"),
        CheckConstraint("kind IN ('client', 'site', 'project')", name="ck_perimeters_kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(128))
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("perimeters.id", ondelete="RESTRICT"))
    # Chemin matérialisé (ex. « /3/7/ ») : rend le test « est descendant de » trivial et indexable.
    path: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class User(Base):
    """Compte utilisateur local."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(128))
    password_hash: Mapped[str] = mapped_column(String(256))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None]
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    password_changed_at: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]

    bindings: Mapped[list[RoleBindingRow]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )


class RoleBindingRow(Base):
    """Attribution d'un rôle à un utilisateur, globale (admin) ou sur un périmètre."""

    __tablename__ = "role_bindings"
    __table_args__ = (
        UniqueConstraint("user_id", "role", "perimeter_id", name="uq_role_bindings"),
        CheckConstraint(
            "(role = 'admin') = (perimeter_id IS NULL)", name="ck_role_bindings_admin_global"
        ),
        CheckConstraint(
            "role IN ('admin', 'auditeur', 'validateur', 'analyste', 'lecteur')",
            name="ck_role_bindings_role",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(16))
    perimeter_id: Mapped[int | None] = mapped_column(
        ForeignKey("perimeters.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    user: Mapped[User] = relationship(back_populates="bindings")
    perimeter: Mapped[Perimeter | None] = relationship(lazy="joined")


class SessionRow(Base):
    """Session web côté serveur ; seule l'empreinte du jeton est stockée."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False)

    user: Mapped[User] = relationship(lazy="joined")


class AuditEventRow(Base):
    """Événement du journal d'audit applicatif (ajout seul, chaîné par hash)."""

    __tablename__ = "audit_events"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    ts: Mapped[datetime]
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(128))
    details: Mapped[dict[str, Any]]
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class JobRow(Base):
    """Tâche longue de la file interne (ADR-0007)."""

    __tablename__ = "jobs"
    __table_args__ = (
        Index("ix_jobs_claim", "state", "run_after"),
        CheckConstraint(
            "state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="ck_jobs_state",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(64))
    params: Mapped[dict[str, Any]]
    state: Mapped[str] = mapped_column(String(16), default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    run_after: Mapped[datetime]
    locked_by: Mapped[str | None] = mapped_column(String(128))
    locked_until: Mapped[datetime | None]
    progress: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    perimeter_id: Mapped[int | None] = mapped_column(ForeignKey("perimeters.id"))
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]


class ConfigImportRow(Base):
    """Configuration importée : original chiffré, NIR produit et rapport d'analyse (phase 3).

    Le fichier d'origine contient des secrets : il n'est conservé que chiffré par enveloppe
    (:func:`fwaudit.core.crypto.seal_blob`, contexte ``config-import:<sha256>``) et n'est jamais
    restitué par l'interface. Le NIR ne porte que des empreintes de secrets.
    """

    __tablename__ = "config_imports"
    __table_args__ = (
        Index("ix_config_imports_perimeter", "perimeter_id", "created_at"),
        CheckConstraint(
            "status IN ('queued', 'succeeded', 'failed')", name="ck_config_imports_status"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    perimeter_id: Mapped[int] = mapped_column(ForeignKey("perimeters.id", ondelete="RESTRICT"))
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    original: Mapped[bytes] = mapped_column(LargeBinary)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    parser: Mapped[str] = mapped_column(String(64))
    parser_version: Mapped[str | None] = mapped_column(String(32))
    vendor: Mapped[str | None] = mapped_column(String(32))
    document: Mapped[dict[str, Any] | None]
    report: Mapped[dict[str, Any] | None]
    stats: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]

    perimeter: Mapped[Perimeter] = relationship(lazy="joined")


class AuditRunRow(Base):
    """Audit d'un import par des packs de règles : résultat complet en JSON (phase 4).

    Le résultat (:class:`fwaudit.audit.result.AuditResult`) est revalidé à chaque lecture ; la
    synthèse par sévérité est dupliquée dans ``summary`` pour les listes. Un audit disparaît avec
    son import.
    """

    __tablename__ = "audit_runs"
    __table_args__ = (
        Index("ix_audit_runs_import", "import_id", "created_at"),
        CheckConstraint("status IN ('queued', 'succeeded', 'failed')", name="ck_audit_runs_status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    packs: Mapped[dict[str, Any]]
    result: Mapped[dict[str, Any] | None]
    summary: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]

    config_import: Mapped[ConfigImportRow] = relationship(lazy="joined")


class ConversionRunRow(Base):
    """Conversion d'un équipement importé vers un autre constructeur (phase 6, ADR-0020).

    Le texte produit est conservé tel qu'il a été comparé : l'export remet exactement la version
    acquittée, même après une mise à jour du renderer. Une conversion disparaît avec son import.
    """

    __tablename__ = "conversion_runs"
    __table_args__ = (
        Index("ix_conversion_runs_import", "import_id", "created_at"),
        CheckConstraint(
            "status IN ('queued', 'succeeded', 'failed')", name="ck_conversion_runs_status"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    device_id: Mapped[str] = mapped_column(String(64))
    device_name: Mapped[str] = mapped_column(Text)
    target: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    # Chargée seulement à l'export : elle peut être volumineuse.
    output: Mapped[str | None] = mapped_column(Text, deferred=True)
    result: Mapped[dict[str, Any] | None]
    summary: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    acknowledged_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    acknowledged_at: Mapped[datetime | None]
    acknowledgement: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]

    config_import: Mapped[ConfigImportRow] = relationship(lazy="joined")
