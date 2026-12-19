"""Service d'administration : utilisateurs, attributions de rôles, périmètres, journal d'audit.

Chaque opération vérifie la permission de l'acteur **côté serveur** (aucune confiance dans
l'interface) et laisse une trace dans le journal d'audit. Garde-fous contre l'auto-escalade : un
administrateur ne peut ni modifier ses propres rôles, ni désactiver son propre compte.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Mapping

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwaudit.auth import passwords
from fwaudit.auth.password_policy import password_problems
from fwaudit.auth.rbac import Permission, Role
from fwaudit.auth.service import AuthContext
from fwaudit.core.audit_trail import ChainVerification
from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.db import audit_log
from fwaudit.db.models import AuditEventRow, Perimeter, RoleBindingRow, SessionRow, User

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
PERIMETER_NAME_MAX = 128
# Type de nœud attendu sous chaque type de parent (None = racine).
_CHILD_KIND = {None: "client", "client": "site", "site": "project"}


def _check_new_password(password: str, username: str) -> None:
    """Lève :class:`ValidationError` si ``password`` ne respecte pas la politique."""
    problems = password_problems(password, username=username)
    if problems:
        raise ValidationError(" ".join(problems))


def create_initial_admin(
    session: Session, clock: Clock, *, username: str, display_name: str, password: str
) -> User:
    """Crée le premier administrateur (commande d'installation, hors interface web).

    Raises:
        ValidationError: si un administrateur actif existe déjà ou si les données sont invalides.
    """
    existing = session.scalar(
        select(func.count())
        .select_from(RoleBindingRow)
        .join(User)
        .where(RoleBindingRow.role == Role.ADMIN.value, User.is_active.is_(True))
    )
    if existing:
        raise ValidationError("Un administrateur actif existe déjà.")
    user = _new_user(session, username, display_name, password, must_change=False)
    session.add(RoleBindingRow(user_id=user.id, role=Role.ADMIN.value, perimeter_id=None))
    audit_log.append_event(
        session, clock, actor="cli", action="admin.bootstrap", target=f"user:{user.id}"
    )
    return user


def _new_user(
    session: Session, username: str, display_name: str, password: str, *, must_change: bool
) -> User:
    """Valide et crée un compte (sans attribution)."""
    name = username.strip().lower()
    if not USERNAME_RE.match(name):
        raise ValidationError(
            "Identifiant invalide : 2 à 64 caractères parmi a-z, 0-9, « . », « _ », « - »."
        )
    if not display_name.strip() or len(display_name) > PERIMETER_NAME_MAX:
        raise ValidationError("Nom affiché obligatoire (128 caractères au plus).")
    if session.scalar(select(User.id).where(func.lower(User.username) == name)) is not None:
        raise ValidationError("Cet identifiant est déjà utilisé.")
    _check_new_password(password, name)
    user = User(
        username=name,
        display_name=display_name.strip(),
        password_hash=passwords.hash_password(password),
        must_change_password=must_change,
        totp_enabled=False,
        failed_attempts=0,
        is_active=True,
    )
    session.add(user)
    session.flush()
    return user


class AdminService:
    """Opérations d'administration, au nom d'un acteur authentifié.

    Args:
        session: Session de base de données (transaction gérée par l'appelant).
        clock: Horloge.
        actor: Contexte de l'utilisateur qui agit.
    """

    def __init__(self, session: Session, clock: Clock, actor: AuthContext) -> None:
        """Initialise le service."""
        self._db = session
        self._clock = clock
        self._actor = actor

    # --- utilisateurs ----------------------------------------------------------------------

    def list_users(self) -> list[User]:
        """Liste tous les comptes, triés par identifiant."""
        self._actor.require(Permission.MANAGE_USERS)
        return list(self._db.scalars(select(User).order_by(User.username)))

    def get_user(self, user_id: int) -> User:
        """Retourne un compte ou lève :class:`NotFoundError`."""
        self._actor.require(Permission.MANAGE_USERS)
        user = self._db.get(User, user_id)
        if user is None:
            raise NotFoundError(f"user:{user_id}")
        return user

    def create_user(self, username: str, display_name: str, temporary_password: str) -> User:
        """Crée un compte avec un mot de passe temporaire (à changer à la première connexion)."""
        self._actor.require(Permission.MANAGE_USERS)
        user = _new_user(self._db, username, display_name, temporary_password, must_change=True)
        self._audit("admin.user.created", f"user:{user.id}", {"username": user.username})
        return user

    def set_active(self, user_id: int, *, active: bool) -> None:
        """Active ou désactive un compte ; la désactivation ferme ses sessions."""
        user = self.get_user(user_id)
        if user.id == self._actor.user_id and not active:
            raise PermissionDeniedError("Impossible de désactiver son propre compte.")
        user.is_active = active
        if not active:
            self._revoke_sessions(user.id)
        self._audit("admin.user.activated" if active else "admin.user.disabled", f"user:{user.id}")

    def reset_password(self, user_id: int, temporary_password: str) -> None:
        """Attribue un mot de passe temporaire et ferme les sessions du compte."""
        user = self.get_user(user_id)
        _check_new_password(temporary_password, user.username)
        user.password_hash = passwords.hash_password(temporary_password)
        user.must_change_password = True
        self._revoke_sessions(user.id)
        self._audit("admin.user.password_reset", f"user:{user.id}")

    def reset_mfa(self, user_id: int) -> None:
        """Supprime le TOTP d'un compte (réenrôlement à la prochaine connexion)."""
        user = self.get_user(user_id)
        user.totp_enabled = False
        user.totp_secret_enc = None
        user.totp_last_step = None
        self._revoke_sessions(user.id)
        self._audit("admin.user.mfa_reset", f"user:{user.id}")

    def unlock(self, user_id: int) -> None:
        """Lève le verrouillage d'un compte."""
        user = self.get_user(user_id)
        user.failed_attempts = 0
        user.locked_until = None
        self._audit("admin.user.unlocked", f"user:{user.id}")

    # --- attributions de rôles ---------------------------------------------------------------

    def grant(self, user_id: int, role: Role, perimeter_id: int | None) -> RoleBindingRow:
        """Attribue ``role`` à un utilisateur, globalement (admin) ou sur un périmètre."""
        user = self.get_user(user_id)
        self._forbid_self(user.id)
        if (role is Role.ADMIN) != (perimeter_id is None):
            raise ValidationError(
                "Le rôle admin est global ; les autres rôles exigent un périmètre."
            )
        if perimeter_id is not None and self._db.get(Perimeter, perimeter_id) is None:
            raise NotFoundError(f"perimeter:{perimeter_id}")
        if any(b.role == role.value and b.perimeter_id == perimeter_id for b in user.bindings):
            raise ValidationError("Cette attribution existe déjà.")
        binding = RoleBindingRow(user_id=user.id, role=role.value, perimeter_id=perimeter_id)
        user.bindings.append(binding)
        self._db.flush()
        details = {"role": role.value, "perimeter_id": perimeter_id}
        self._audit("admin.role.granted", f"user:{user.id}", details)
        return binding

    def revoke(self, binding_id: int) -> None:
        """Retire une attribution de rôle."""
        self._actor.require(Permission.MANAGE_USERS)
        binding = self._db.get(RoleBindingRow, binding_id)
        if binding is None:
            raise NotFoundError(f"binding:{binding_id}")
        self._forbid_self(binding.user_id)
        details = {"role": binding.role, "perimeter_id": binding.perimeter_id}
        self._db.delete(binding)
        self._audit("admin.role.revoked", f"user:{binding.user_id}", details)

    # --- périmètres --------------------------------------------------------------------------

    def list_perimeters(self) -> list[Perimeter]:
        """Liste les périmètres dans l'ordre de l'arborescence."""
        self._actor.require(Permission.MANAGE_USERS)
        return list(self._db.scalars(select(Perimeter).order_by(Perimeter.path)))

    def create_perimeter(self, name: str, parent_id: int | None) -> Perimeter:
        """Crée un client (racine), un site (sous un client) ou un projet (sous un site)."""
        self._actor.require(Permission.MANAGE_USERS)
        clean = name.strip()
        if not clean or len(clean) > PERIMETER_NAME_MAX:
            raise ValidationError("Nom de périmètre obligatoire (128 caractères au plus).")
        parent = None
        if parent_id is not None:
            parent = self._db.get(Perimeter, parent_id)
            if parent is None:
                raise NotFoundError(f"perimeter:{parent_id}")
        kind = _CHILD_KIND.get(parent.kind if parent else None)
        if kind is None:
            raise ValidationError("Un projet ne peut pas contenir de sous-périmètre.")
        siblings = select(Perimeter.id).where(
            Perimeter.parent_id.is_(None) if parent is None else Perimeter.parent_id == parent.id,
            func.lower(Perimeter.name) == clean.lower(),
        )
        if self._db.scalar(siblings) is not None:
            raise ValidationError("Un périmètre de ce nom existe déjà à cet endroit.")
        # Le chemin dépend de l'identifiant : insertion avec un chemin provisoire unique, puis
        # mise à jour une fois l'identifiant connu, dans la même transaction.
        perimeter = Perimeter(
            kind=kind, name=clean, parent_id=parent_id, path=f"tmp-{secrets.token_hex(16)}"
        )
        self._db.add(perimeter)
        self._db.flush()
        perimeter.path = f"{parent.path if parent else '/'}{perimeter.id}/"
        self._db.flush()
        self._audit("admin.perimeter.created", f"perimeter:{perimeter.id}", {"kind": kind})
        return perimeter

    # --- journal d'audit ---------------------------------------------------------------------

    def audit_events(self, limit: int = 100, offset: int = 0) -> list[AuditEventRow]:
        """Retourne les événements récents du journal d'audit."""
        self._actor.require(Permission.VIEW_AUDIT_LOG)
        return audit_log.recent_events(self._db, limit=limit, offset=offset)

    def verify_audit_log(self) -> ChainVerification:
        """Vérifie l'intégrité de la chaîne du journal et trace la vérification."""
        self._actor.require(Permission.VIEW_AUDIT_LOG)
        result = audit_log.verify(self._db)
        details = {"valid": result.valid, "checked": result.checked, "broken_at": result.broken_at}
        self._audit("admin.audit_log.verified", "", details)
        return result

    # --- interne -----------------------------------------------------------------------------

    def _forbid_self(self, user_id: int) -> None:
        """Interdit à l'acteur de modifier ses propres attributions (auto-escalade)."""
        if user_id == self._actor.user_id:
            raise PermissionDeniedError("Impossible de modifier ses propres rôles.")

    def _revoke_sessions(self, user_id: int) -> None:
        """Ferme toutes les sessions d'un utilisateur."""
        for row in self._db.scalars(select(SessionRow).where(SessionRow.user_id == user_id)):
            self._db.delete(row)

    def _audit(self, action: str, target: str, details: Mapping[str, object] | None = None) -> None:
        """Ajoute un événement au journal au nom de l'acteur."""
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._actor.username,
            action=action,
            target=target,
            details=details,
        )
