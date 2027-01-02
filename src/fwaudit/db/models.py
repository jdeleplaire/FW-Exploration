"""Modèles ORM (SQLAlchemy 2) : projets, utilisateurs, rôles, sessions, journal, tâches, imports.

Conventions :
    * horodatages toujours en UTC, avec fuseau côté Python (:class:`UtcDateTime`) ;
    * identifiants jamais réutilisés (``sqlite_autoincrement``) : le journal d'audit les cite ;
    * aucun secret en clair : empreinte Argon2id pour les mots de passe, empreinte SHA-256 pour les
      jetons de session, chiffré AES-GCM pour les secrets TOTP et les fichiers importés ;
    * la table ``audit_events`` est protégée en écriture par des déclencheurs (voir la migration).
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any, override

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from fwaudit.vendors.paloalto import PANORAMA_PARSER_NAME

NO_REUSE = {"sqlite_autoincrement": True}


class UtcDateTime(TypeDecorator[datetime]):
    """Horodatage UTC : SQLite ne conserve pas le fuseau, il est vérifié puis rétabli ici."""

    impl = DateTime
    cache_ok = True

    @override
    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Convertit en UTC sans fuseau ; refuse un horodatage sans fuseau."""
        if value is None:
            return None
        if value.tzinfo is None:
            msg = "horodatage sans fuseau refusé"
            raise ValueError(msg)
        return value.astimezone(UTC).replace(tzinfo=None)

    @override
    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Rétablit le fuseau UTC."""
        return None if value is None else value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    """Classe de base des modèles ORM."""

    type_annotation_map = {  # noqa: RUF012 - attribut lu par SQLAlchemy
        dict[str, Any]: JSON(none_as_null=True),
        list[str]: JSON(none_as_null=True),
        datetime: UtcDateTime(),
    }


class Project(Base):
    """Projet d'audit : unité de cloisonnement des accès et des configurations."""

    __tablename__ = "projects"
    __table_args__ = (NO_REUSE,)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    # Nom sans casse : unicité et tri (``lower()`` de SQLite ignore les lettres accentuées).
    name_key: Mapped[str] = mapped_column(String(256), unique=True)
    technology: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime]


class User(Base):
    """Compte utilisateur local."""

    __tablename__ = "users"
    __table_args__ = (
        Index("uq_users_username_lower", text("lower(username)"), unique=True),
        NO_REUSE,
    )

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
    """Attribution d'un rôle à un utilisateur, globale (admin) ou sur un projet."""

    __tablename__ = "role_bindings"
    __table_args__ = (
        UniqueConstraint("user_id", "role", "project_id", name="uq_role_bindings"),
        CheckConstraint(
            "(role = 'admin') = (project_id IS NULL)", name="ck_role_bindings_admin_global"
        ),
        CheckConstraint(
            "role IN ('admin', 'auditeur', 'lecteur')",
            name="ck_role_bindings_role",
        ),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(16))
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    user: Mapped[User] = relationship(back_populates="bindings")
    project: Mapped[Project | None] = relationship(lazy="joined")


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
    """Tâche longue de la file interne, exécutée une seule fois."""

    __tablename__ = "jobs"
    __table_args__ = (
        Index("ix_jobs_state", "state", "id"),
        CheckConstraint(
            "state IN ('queued', 'running', 'succeeded', 'failed')", name="ck_jobs_state"
        ),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(64))
    params: Mapped[dict[str, Any]]
    state: Mapped[str] = mapped_column(String(16), default="queued")
    result: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"))
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]


class ConfigImportRow(Base):
    """Configuration importée : original chiffré, NIR produit et rapport d'analyse (phase 3).

    Le fichier d'origine contient des secrets : il n'est conservé que chiffré par enveloppe
    (:func:`fwaudit.core.crypto.seal_blob`, contexte ``config-import:<sha256>``) et n'est jamais
    restitué par l'interface. Le NIR ne porte que des empreintes de secrets.

    Une copie de travail est une ligne dont ``base_id`` désigne l'import d'origine, jamais modifié :
    elle n'a ni fichier ni document, seulement ses éléments en lignes et ses modifications
    (:class:`RuleEditRow`).
    """

    __tablename__ = "config_imports"
    __table_args__ = (
        Index("ix_config_imports_project", "project_id", "created_at"),
        Index("uq_config_imports_base", "base_id", unique=True),
        CheckConstraint(
            "status IN ('queued', 'succeeded', 'failed')", name="ck_config_imports_status"
        ),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="RESTRICT"))
    # Copie de travail : import d'origine, et nombre de changements qu'elle a connus.
    base_id: Mapped[int | None] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    revision: Mapped[int] = mapped_column(default=0)
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    # Chargé seulement par le worker : il peut être volumineux.
    original: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    parser: Mapped[str] = mapped_column(String(64))
    parser_version: Mapped[str | None] = mapped_column(String(32))
    vendor: Mapped[str | None] = mapped_column(String(32))
    # Volumineux eux aussi : lus à la demande, jamais avec les listes.
    document: Mapped[dict[str, Any] | None] = mapped_column(deferred=True)
    report: Mapped[dict[str, Any] | None] = mapped_column(deferred=True)
    stats: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]

    project: Mapped[Project] = relationship(lazy="joined")

    @property
    def central(self) -> bool:
        """Vrai pour une configuration de Panorama, avec ou sans celles de ses pare-feu."""
        return self.parser == PANORAMA_PARSER_NAME or bool((self.stats or {}).get("levels"))


class ElementRow(Base):
    """Élément du modèle neutre, en ligne, pour filtrer, chercher et paginer côté serveur.

    ``data`` porte l'élément complet ; les autres colonnes n'en sont que l'index. ``search`` réunit
    en minuscules nom, commentaire, étiquettes et valeurs. ``seq`` est l'ordre du document, donc
    l'ordre d'évaluation pour les règles.
    """

    __tablename__ = "model_elements"
    __table_args__ = (
        UniqueConstraint("import_id", "element_id", name="uq_model_elements_element"),
        Index("ix_model_elements_kind", "import_id", "kind", "seq"),
        Index("ix_model_elements_name", "import_id", "name_key"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    seq: Mapped[int]
    element_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(32))
    device: Mapped[str] = mapped_column(Text)
    context: Mapped[str] = mapped_column(Text)
    context_id: Mapped[str | None] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(Text)
    name_key: Mapped[str] = mapped_column(Text)
    stage: Mapped[str | None] = mapped_column(String(16))
    origin_level: Mapped[str | None] = mapped_column(String(32))
    origin_name: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool | None]
    action: Mapped[str | None] = mapped_column(String(16))
    search: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]]


class ReferenceRow(Base):
    """Référence d'un élément à un autre : répond à « où est utilisé cet objet ? »."""

    __tablename__ = "model_references"
    __table_args__ = (
        Index("ix_model_references_target", "import_id", "target_id"),
        Index("ix_model_references_source", "import_id", "source_id"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    source_id: Mapped[str] = mapped_column(String(64))
    target_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(32))


class AddressRangeRow(Base):
    """Plage d'adresses couverte par un objet, pour chercher une adresse IP.

    Les bornes sont écrites en 32 chiffres hexadécimaux : l'ordre du texte est celui des adresses.
    """

    __tablename__ = "model_ranges"
    __table_args__ = (
        Index("ix_model_ranges_bounds", "import_id", "family", "first", "last"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    element_id: Mapped[str] = mapped_column(String(64))
    family: Mapped[int]
    first: Mapped[str] = mapped_column(String(32))
    last: Mapped[str] = mapped_column(String(32))


class RuleEditRow(Base):
    """Modification d'une règle dans une copie de travail.

    Les modifications ne sont jamais réécrites : une annulation les marque. L'état de la copie est
    celui de l'import d'origine, auquel s'ajoutent les modifications non annulées, dans l'ordre.
    """

    __tablename__ = "rule_edits"
    __table_args__ = (
        Index("ix_rule_edits_import", "import_id", "id"),
        CheckConstraint(
            "kind IN ('create', 'update', 'move', 'delete')", name="ck_rule_edits_kind"
        ),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    # Modifications faites, et annulées, ensemble.
    batch: Mapped[int]
    kind: Mapped[str] = mapped_column(String(16))
    # Base de règles, clé de la règle, et nom dans l'import (``None`` : règle créée).
    layer: Mapped[dict[str, Any]]
    rule_key: Mapped[str] = mapped_column(String(64))
    base_name: Mapped[str | None] = mapped_column(Text)
    # Règle avant et après, par noms ; nom affiché.
    rule_name: Mapped[str] = mapped_column(Text)
    before: Mapped[dict[str, Any] | None]
    after: Mapped[dict[str, Any] | None]
    # Place d'une règle créée ou déplacée.
    anchor_key: Mapped[str | None] = mapped_column(String(64))
    anchor_after: Mapped[bool | None]
    # Contrôle dont la modification est le correctif.
    control: Mapped[str | None] = mapped_column(String(64))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    undone_at: Mapped[datetime | None]
    undone_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    author: Mapped[User | None] = relationship(lazy="joined", foreign_keys=[user_id])
    undoer: Mapped[User | None] = relationship(lazy="joined", foreign_keys=[undone_by])


class SavedFilterRow(Base):
    """Filtre enregistré par un utilisateur pour une vue (paramètres d'URL déjà validés)."""

    __tablename__ = "saved_filters"
    __table_args__ = (
        UniqueConstraint("user_id", "view", "name", name="uq_saved_filters_name"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    view: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(80))
    params: Mapped[dict[str, Any]]
    updated_at: Mapped[datetime]


class AuditRunRow(Base):
    """Analyse d'un import par des packs de règles.

    ``result`` porte le résultat (:class:`fwaudit.audit.result.AuditResult`) sans ses constats, qui
    sont en lignes dans ``audit_findings`` ; il est revalidé à chaque lecture. ``summary`` (constats
    par sévérité) et ``controls`` (statut de chaque contrôle, pour le score) en sont extraits pour
    les listes. Une analyse disparaît avec son import.
    """

    __tablename__ = "audit_runs"
    __table_args__ = (
        Index("ix_audit_runs_import", "import_id", "created_at"),
        CheckConstraint("status IN ('queued', 'succeeded', 'failed')", name="ck_audit_runs_status"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("config_imports.id", ondelete="CASCADE"))
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    packs: Mapped[dict[str, Any]]
    result: Mapped[dict[str, Any] | None] = mapped_column(deferred=True)
    summary: Mapped[dict[str, Any] | None]
    controls: Mapped[dict[str, Any] | None]
    error: Mapped[str | None] = mapped_column(Text)
    # État de la copie de travail analysée ; 0 pour un import.
    revision: Mapped[int] = mapped_column(default=0)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]

    config_import: Mapped[ConfigImportRow] = relationship(lazy="joined")


class FindingRow(Base):
    """Constat d'une analyse : élément non conforme, ou pour lequel un contrôle ne conclut pas."""

    __tablename__ = "audit_findings"
    __table_args__ = (
        Index("ix_audit_findings_run", "run_id", "seq"),
        Index("ix_audit_findings_tracking", "run_id", "rule_id", "tracking_id"),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("audit_runs.id", ondelete="CASCADE"))
    seq: Mapped[int]
    rule_id: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    element_id: Mapped[str] = mapped_column(Text)
    element_name: Mapped[str] = mapped_column(Text)
    device: Mapped[str] = mapped_column(Text)
    context: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)
    # Nom et message en minuscules (``lower()`` de SQLite ignore les lettres accentuées).
    search: Mapped[str] = mapped_column(Text)
    # Preuve et emplacement dans le fichier importé.
    detail: Mapped[dict[str, Any]]
    # Identifiant du suivi : l'élément, ou sa définition s'il est hérité d'un niveau de Panorama.
    tracking_id: Mapped[str] = mapped_column(Text, server_default="")
    # Niveau qui définit l'élément ; vide s'il est propre à l'équipement.
    scope_level: Mapped[str] = mapped_column(String(32), server_default="")
    scope_name: Mapped[str] = mapped_column(Text, server_default="")
    # Identifiants des contextes concernés ; vide si l'analyse ne connaît pas les niveaux.
    affected: Mapped[list[str]] = mapped_column(server_default="[]")


class FindingTrackingRow(Base):
    """Suivi d'un constat dans un projet.

    Rattaché au contrôle et à l'élément (ou à sa définition, ``FindingRow.tracking_id``), dont
    l'identifiant est déterministe : le suivi survit à une nouvelle analyse et à un
    nouvel import de la même configuration.
    """

    __tablename__ = "finding_tracking"
    __table_args__ = (
        UniqueConstraint("project_id", "rule_id", "element_id", name="uq_finding_tracking_target"),
        CheckConstraint(
            "status IN ('todo', 'in_progress', 'fixed', 'exception')",
            name="ck_finding_tracking_status",
        ),
        CheckConstraint(
            "status != 'exception' OR (justification != '' AND exception_until IS NOT NULL)",
            name="ck_finding_tracking_exception",
        ),
        NO_REUSE,
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(String(64))
    element_id: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16))
    comment: Mapped[str] = mapped_column(Text, default="")
    justification: Mapped[str] = mapped_column(Text, default="")
    exception_until: Mapped[date | None] = mapped_column(Date)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime]

    author: Mapped[User | None] = relationship(lazy="joined")
