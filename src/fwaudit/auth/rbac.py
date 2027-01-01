"""Contrôle d'accès par rôle et par projet.

Modèle :
    * ``admin`` est **global** : comptes, paramètres et tous les projets ;
    * ``auditeur`` et ``lecteur`` sont attribués **projet par projet**.

Ce module est pur (aucune base, aucun web) : les vérifications côté serveur l'appellent sur chaque
point d'accès, et les tests de permissions l'exercent exhaustivement.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    """Rôles de l'application."""

    ADMIN = "admin"
    AUDITOR = "auditeur"
    READER = "lecteur"


class Permission(StrEnum):
    """Permissions élémentaires vérifiées par les points d'accès."""

    # Permissions globales (administrateur)
    MANAGE_USERS = "users.manage"
    MANAGE_PROJECTS = "projects.manage"
    VIEW_AUDIT_LOG = "audit_log.view"
    # Permissions exercées dans un projet
    CONFIG_VIEW = "config.view"
    CONFIG_IMPORT = "config.import"
    CONFIG_EXPORT = "config.export"
    CONFIG_EDIT = "config.edit"
    CONFIG_DELETE = "config.delete"
    AUDIT_RUN = "audit.run"
    REPORT_EXPORT = "report.export"


GLOBAL_PERMISSIONS = frozenset(
    {Permission.MANAGE_USERS, Permission.MANAGE_PROJECTS, Permission.VIEW_AUDIT_LOG}
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.AUDITOR: frozenset(Permission) - GLOBAL_PERMISSIONS,
    Role.READER: frozenset({Permission.CONFIG_VIEW, Permission.REPORT_EXPORT}),
}


@dataclass(frozen=True, slots=True)
class RoleBinding:
    """Attribution d'un rôle, globale (``project_id is None``) ou sur un projet.

    Attributes:
        role: Rôle attribué.
        project_id: Projet concerné ; ``None`` seulement pour ``admin``.
    """

    role: Role
    project_id: int | None

    def __post_init__(self) -> None:
        """Vérifie la cohérence entre rôle et portée."""
        if (self.role is Role.ADMIN) != (self.project_id is None):
            msg = "le rôle admin est global ; les autres rôles exigent un projet"
            raise ValueError(msg)


def has_permission(
    bindings: Iterable[RoleBinding], permission: Permission, project_id: int | None = None
) -> bool:
    """Décide si un ensemble d'attributions accorde ``permission``.

    Args:
        bindings: Attributions de l'utilisateur.
        permission: Permission demandée.
        project_id: Projet de la ressource ; obligatoire pour une permission de projet.

    Returns:
        ``True`` si au moins une attribution accorde la permission.

    Raises:
        ValueError: si une permission de projet est demandée sans projet.
    """
    if permission not in GLOBAL_PERMISSIONS and project_id is None:
        msg = f"la permission {permission} exige un projet"
        raise ValueError(msg)
    return any(
        permission in ROLE_PERMISSIONS[b.role] and b.project_id in {None, project_id}
        for b in bindings
    )


def visible_projects(
    bindings: Iterable[RoleBinding], permission: Permission
) -> frozenset[int] | None:
    """Projets sur lesquels ``permission`` est accordée ; ``None`` signifie tous les projets."""
    granted = [b.project_id for b in bindings if permission in ROLE_PERMISSIONS[b.role]]
    if None in granted:
        return None
    return frozenset(p for p in granted if p is not None)
