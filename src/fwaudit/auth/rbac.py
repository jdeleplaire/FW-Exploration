"""Contrôle d'accès à base de rôles (RBAC) cloisonné par périmètre.

Modèle (docs/phase0/perimetre-v1.md, §2) :
    * un **périmètre** est un nœud d'une hiérarchie fixe client > site > projet, identifié par un
      chemin matérialisé (``/3/``, ``/3/7/``, ``/3/7/12/``) ;
    * une **attribution** lie un utilisateur à un rôle **sur un périmètre** ; elle vaut pour le
      périmètre et tous ses descendants ;
    * le rôle ``admin`` est **global** (sans périmètre) et ne donne accès à aucune donnée métier :
      séparation entre administration de la plateforme et accès aux configurations.

Ce module est pur (aucune base, aucun web) : les vérifications côté serveur l'appellent sur chaque
point d'accès, et les tests de permissions l'exercent exhaustivement.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    """Rôles de la plateforme."""

    ADMIN = "admin"
    AUDITOR = "auditeur"
    APPROVER = "validateur"
    ANALYST = "analyste"
    READER = "lecteur"


class Permission(StrEnum):
    """Permissions élémentaires vérifiées par les points d'accès."""

    # Permissions globales (rôle admin, sans périmètre)
    MANAGE_USERS = "users.manage"
    MANAGE_SETTINGS = "settings.manage"
    VIEW_AUDIT_LOG = "audit_log.view"
    # Permissions métier (exercées dans un périmètre)
    CONFIG_IMPORT = "config.import"
    CONFIG_VIEW = "config.view"
    CONFIG_DELETE = "config.delete"
    AUDIT_RUN = "audit.run"
    REPORT_EXPORT = "report.export"
    LOGS_IMPORT = "logs.import"
    HARDENING_PROPOSE = "hardening.propose"
    HARDENING_APPROVE = "hardening.approve"
    HARDENING_EXPORT = "hardening.export"
    CONVERSION_RUN = "conversion.run"


GLOBAL_PERMISSIONS = frozenset(
    {Permission.MANAGE_USERS, Permission.MANAGE_SETTINGS, Permission.VIEW_AUDIT_LOG}
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: GLOBAL_PERMISSIONS,
    Role.AUDITOR: frozenset(
        {
            Permission.CONFIG_IMPORT,
            Permission.CONFIG_VIEW,
            Permission.CONFIG_DELETE,
            Permission.AUDIT_RUN,
            Permission.REPORT_EXPORT,
            Permission.LOGS_IMPORT,
            Permission.HARDENING_PROPOSE,
            Permission.HARDENING_EXPORT,
            Permission.CONVERSION_RUN,
        }
    ),
    Role.APPROVER: frozenset(
        {
            Permission.CONFIG_VIEW,
            Permission.REPORT_EXPORT,
            Permission.HARDENING_APPROVE,
            Permission.HARDENING_EXPORT,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.CONFIG_IMPORT,
            Permission.CONFIG_VIEW,
            Permission.REPORT_EXPORT,
            Permission.LOGS_IMPORT,
        }
    ),
    Role.READER: frozenset({Permission.CONFIG_VIEW}),
}


@dataclass(frozen=True, slots=True)
class RoleBinding:
    """Attribution d'un rôle, globale (``perimeter_path is None``) ou sur un périmètre.

    Attributes:
        role: Rôle attribué.
        perimeter_path: Chemin matérialisé du périmètre (ex. ``/3/7/``), ``None`` pour ``admin``.
    """

    role: Role
    perimeter_path: str | None

    def __post_init__(self) -> None:
        """Impose la cohérence rôle/périmètre : admin global, rôles métier sur un périmètre."""
        if (self.role is Role.ADMIN) != (self.perimeter_path is None):
            msg = "le rôle admin est global ; les autres rôles exigent un périmètre"
            raise ValueError(msg)
        if self.perimeter_path is not None and not is_valid_path(self.perimeter_path):
            msg = f"chemin de périmètre invalide : {self.perimeter_path!r}"
            raise ValueError(msg)


def is_valid_path(path: str) -> bool:
    """Valide un chemin matérialisé : ``/<id>/`` répété 1 à 3 fois, identifiants positifs."""
    if not (path.startswith("/") and path.endswith("/")):
        return False
    parts = path.strip("/").split("/")
    max_depth = 3  # client > site > projet
    return 1 <= len(parts) <= max_depth and all(p.isdigit() and int(p) > 0 for p in parts)


def covers(ancestor_path: str, path: str) -> bool:
    """Indique si ``ancestor_path`` est ``path`` lui-même ou l'un de ses ancêtres."""
    return path.startswith(ancestor_path)


def has_permission(
    bindings: Iterable[RoleBinding],
    permission: Permission,
    perimeter_path: str | None = None,
) -> bool:
    """Décide si un ensemble d'attributions accorde ``permission``.

    Args:
        bindings: Attributions de l'utilisateur.
        permission: Permission demandée.
        perimeter_path: Périmètre de la ressource visée ; ignoré pour une permission globale,
            obligatoire pour une permission métier.

    Returns:
        ``True`` si au moins une attribution accorde la permission sur ce périmètre.

    Raises:
        ValueError: si une permission métier est demandée sans périmètre.
    """
    is_global = permission in GLOBAL_PERMISSIONS
    if not is_global and perimeter_path is None:
        msg = f"la permission {permission} exige un périmètre"
        raise ValueError(msg)
    for binding in bindings:
        if permission not in ROLE_PERMISSIONS[binding.role]:
            continue
        if is_global:
            return True
        if (
            binding.perimeter_path is not None
            and perimeter_path is not None
            and covers(binding.perimeter_path, perimeter_path)
        ):
            return True
    return False


def visible_perimeters(bindings: Iterable[RoleBinding], permission: Permission) -> list[str]:
    """Liste les chemins racines sur lesquels ``permission`` est accordée (filtrage des listes).

    Les chemins couverts par un autre chemin de la liste sont retirés.
    """
    roots = sorted(
        {
            b.perimeter_path
            for b in bindings
            if b.perimeter_path is not None and permission in ROLE_PERMISSIONS[b.role]
        },
        key=lambda p: (len(p), p),
    )
    kept: list[str] = []
    for path in roots:
        if not any(covers(k, path) for k in kept):
            kept.append(path)
    return kept
