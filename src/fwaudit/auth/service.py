"""Service d'authentification : connexion, MFA, sessions, changement de mot de passe.

Parcours de connexion (l'ordre est imposé côté serveur) :
    1. identifiant + mot de passe → session **partielle** (5 minutes, aucun accès aux données) ;
    2. code TOTP, ou enrôlement TOTP si l'utilisateur n'en a pas encore → session complète, avec
       **renouvellement du jeton** (protection contre la fixation de session) ;
    3. changement de mot de passe si un mot de passe temporaire a été attribué.

Les échecs de mot de passe **et** de TOTP alimentent le même compteur de verrouillage : connaître le
mot de passe ne permet pas d'essayer les codes TOTP sans limite.

Important pour l'appelant : un échec lève :class:`AuthenticationError` **après** avoir mis à jour le
compteur d'échecs et le journal d'audit. L'appelant doit **valider** la transaction dans ce cas
aussi (et non l'annuler), sinon le verrouillage et la traçabilité seraient perdus.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from fwaudit.auth import lockout, passwords, totp
from fwaudit.auth.password_policy import password_problems
from fwaudit.auth.rbac import Permission, Role, RoleBinding, has_permission
from fwaudit.auth.tokens import new_token, token_digest
from fwaudit.core.clock import Clock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import AuthenticationError, PermissionDeniedError, ValidationError
from fwaudit.db import audit_log
from fwaudit.db.models import SessionRow, User

PENDING_SESSION = timedelta(minutes=5)
GENERIC_FAILURE = "Identifiant, mot de passe ou code invalide, ou compte indisponible."


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Identité et droits de l'utilisateur d'une requête, résolus depuis sa session.

    Attributes:
        user_id: Identifiant de l'utilisateur.
        username: Identifiant de connexion.
        display_name: Nom affiché.
        mfa_verified: Second facteur validé dans cette session.
        totp_enabled: L'utilisateur a enrôlé un TOTP.
        must_change_password: Un mot de passe temporaire doit être changé.
        bindings: Attributions de rôles.
    """

    user_id: int
    username: str
    display_name: str
    mfa_verified: bool
    totp_enabled: bool
    must_change_password: bool
    bindings: tuple[RoleBinding, ...]

    @property
    def fully_authenticated(self) -> bool:
        """Vrai si la session donne accès à l'application (MFA validé, mot de passe définitif)."""
        return self.mfa_verified and not self.must_change_password

    @property
    def is_admin(self) -> bool:
        """Vrai si l'utilisateur a le rôle global ``admin``."""
        return any(b.role is Role.ADMIN for b in self.bindings)

    def can(self, permission: Permission, perimeter_path: str | None = None) -> bool:
        """Indique si l'utilisateur, pleinement authentifié, détient ``permission``."""
        return self.fully_authenticated and has_permission(
            self.bindings, permission, perimeter_path
        )

    def require(self, permission: Permission, perimeter_path: str | None = None) -> None:
        """Lève :class:`PermissionDeniedError` si l'utilisateur ne détient pas ``permission``."""
        if not self.can(permission, perimeter_path):
            raise PermissionDeniedError(permission.value)


def user_bindings(user: User) -> tuple[RoleBinding, ...]:
    """Convertit les attributions stockées d'un utilisateur en objets du modèle RBAC."""
    return tuple(
        RoleBinding(Role(b.role), b.perimeter.path if b.perimeter else None) for b in user.bindings
    )


class AuthService:
    """Opérations d'authentification, exécutées dans la transaction de la session fournie.

    Args:
        session: Session de base de données (transaction gérée par l'appelant).
        clock: Horloge.
        box: Chiffrement des secrets TOTP.
        settings: Paramètres (durées de session).
    """

    def __init__(self, session: Session, clock: Clock, box: SecretBox, settings: Settings) -> None:
        """Initialise le service."""
        self._db = session
        self._clock = clock
        self._box = box
        self._settings = settings

    # --- connexion -------------------------------------------------------------------------

    def login(self, username: str, password: str) -> str:
        """Vérifie identifiant et mot de passe, puis ouvre une session partielle.

        Returns:
            Le jeton de session (à placer dans le cookie).

        Raises:
            AuthenticationError: identifiants invalides, compte verrouillé ou désactivé (message
                générique dans tous les cas).
        """
        now = self._clock.now()
        user = self._find_user(username)
        if user is None:
            passwords.verify_dummy(password)  # temps de réponse indépendant de l'existence
            self._audit("anonymous", "auth.login.failure", f"username:{username[:48]}")
            raise AuthenticationError(GENERIC_FAILURE)
        if not user.is_active or lockout.is_locked(user.locked_until, now):
            self._audit(user.username, "auth.login.refused", f"user:{user.id}")
            raise AuthenticationError(GENERIC_FAILURE)
        if not passwords.verify_password(password, user.password_hash):
            self._register_failure(user, now, "password")
            raise AuthenticationError(GENERIC_FAILURE)
        if passwords.needs_rehash(user.password_hash):
            user.password_hash = passwords.hash_password(password)
        self._audit(user.username, "auth.login.password_ok", f"user:{user.id}")
        return self._open_session(user, now, mfa_verified=False)

    def verify_totp(self, token: str, code: str) -> str:
        """Valide le code TOTP d'une session partielle et renouvelle le jeton.

        Returns:
            Le nouveau jeton de session (session complète).

        Raises:
            AuthenticationError: session invalide, TOTP non enrôlé, code faux ou rejoué.
        """
        row = self._pending_row(token)
        user = row.user
        if not user.totp_enabled or user.totp_secret_enc is None:
            raise AuthenticationError(GENERIC_FAILURE)
        self._check_code(user, code)
        return self._promote(row, "auth.mfa.success")

    def start_totp_enrollment(self, token: str) -> str:
        """Génère (ou régénère) un secret TOTP pour un utilisateur pas encore enrôlé.

        Returns:
            Le secret en base32, à afficher **une seule fois** à l'utilisateur.

        Raises:
            AuthenticationError: session invalide ou TOTP déjà enrôlé.
        """
        user = self._pending_row(token).user
        if user.totp_enabled:
            raise AuthenticationError(GENERIC_FAILURE)
        secret = totp.generate_secret()
        user.totp_secret_enc = self._box.encrypt(secret.encode(), context=f"totp:{user.id}")
        user.totp_last_step = None
        return secret

    def confirm_totp_enrollment(self, token: str, code: str) -> str:
        """Confirme l'enrôlement par un premier code valide ; renouvelle le jeton.

        Returns:
            Le nouveau jeton de session (session complète).
        """
        row = self._pending_row(token)
        user = row.user
        if user.totp_enabled or user.totp_secret_enc is None:
            raise AuthenticationError(GENERIC_FAILURE)
        self._check_code(user, code)
        user.totp_enabled = True
        return self._promote(row, "auth.mfa.enrolled")

    # --- session ---------------------------------------------------------------------------

    def resolve(self, token: str | None) -> AuthContext | None:
        """Résout le contexte d'authentification d'un jeton ; ``None`` si la session est invalide.

        Les sessions expirées (durée absolue ou inactivité) sont supprimées au passage.
        """
        row = self._session_row(token)
        if row is None:
            return None
        row.last_seen_at = self._clock.now()
        user = row.user
        return AuthContext(
            user_id=user.id,
            username=user.username,
            display_name=user.display_name,
            mfa_verified=row.mfa_verified,
            totp_enabled=user.totp_enabled,
            must_change_password=user.must_change_password,
            bindings=user_bindings(user),
        )

    def logout(self, token: str | None) -> None:
        """Ferme la session associée au jeton (sans erreur si elle n'existe plus)."""
        row = self._session_row(token)
        if row is not None:
            self._audit(row.user.username, "auth.logout", f"user:{row.user_id}")
            self._db.delete(row)

    def change_password(self, ctx: AuthContext, current: str, new: str) -> None:
        """Change le mot de passe de l'utilisateur courant et ferme ses autres sessions.

        Raises:
            ValidationError: mot de passe actuel faux ou nouveau mot de passe non conforme.
        """
        user = self._db.get_one(User, ctx.user_id)
        if not passwords.verify_password(current, user.password_hash):
            raise ValidationError("Le mot de passe actuel est incorrect.")
        if new == current:
            raise ValidationError("Le nouveau mot de passe doit être différent de l'actuel.")
        problems = password_problems(new, username=user.username)
        if problems:
            raise ValidationError(" ".join(problems))
        user.password_hash = passwords.hash_password(new)
        user.must_change_password = False
        user.password_changed_at = self._clock.now()
        self._audit(user.username, "auth.password.changed", f"user:{user.id}")

    # --- interne ---------------------------------------------------------------------------

    def _find_user(self, username: str) -> User | None:
        """Recherche un utilisateur par identifiant, sans tenir compte de la casse."""
        stmt = select(User).where(func.lower(User.username) == username.strip().lower())
        return self._db.scalars(stmt).first()

    def _open_session(self, user: User, now: datetime, *, mfa_verified: bool) -> str:
        """Crée une session et retourne son jeton (seule l'empreinte est stockée)."""
        token = new_token()
        lifetime = (
            timedelta(hours=self._settings.session_absolute_hours)
            if mfa_verified
            else PENDING_SESSION
        )
        self._db.add(
            SessionRow(
                token_hash=token_digest(token),
                user_id=user.id,
                created_at=now,
                last_seen_at=now,
                expires_at=now + lifetime,
                mfa_verified=mfa_verified,
            )
        )
        self._db.flush()
        return token

    def _session_row(self, token: str | None) -> SessionRow | None:
        """Charge une session valide (non expirée, utilisateur actif) ; purge si expirée."""
        if not token:
            return None
        row = self._db.scalars(
            select(SessionRow).where(SessionRow.token_hash == token_digest(token))
        ).first()
        if row is None:
            return None
        now = self._clock.now()
        idle = timedelta(minutes=self._settings.session_idle_minutes)
        if now >= row.expires_at or now - row.last_seen_at > idle or not row.user.is_active:
            self._db.delete(row)
            self._db.flush()
            return None
        return row

    def _pending_row(self, token: str) -> SessionRow:
        """Charge une session **partielle** valide, ou lève :class:`AuthenticationError`."""
        row = self._session_row(token)
        if row is None or row.mfa_verified:
            raise AuthenticationError(GENERIC_FAILURE)
        return row

    def _check_code(self, user: User, code: str) -> None:
        """Vérifie un code TOTP (anti-rejeu, verrouillage) ; lève en cas d'échec."""
        now = self._clock.now()
        if lockout.is_locked(user.locked_until, now) or user.totp_secret_enc is None:
            raise AuthenticationError(GENERIC_FAILURE)
        secret = self._box.decrypt(user.totp_secret_enc, context=f"totp:{user.id}").decode()
        step = totp.verify(secret, code, now.timestamp(), last_used_step=user.totp_last_step)
        if step is None:
            self._register_failure(user, now, "totp")
            raise AuthenticationError(GENERIC_FAILURE)
        user.totp_last_step = step

    def _promote(self, row: SessionRow, action: str) -> str:
        """Remplace une session partielle par une session complète (nouveau jeton)."""
        user = row.user
        now = self._clock.now()
        user.failed_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        self._db.delete(row)
        self._audit(user.username, action, f"user:{user.id}")
        return self._open_session(user, now, mfa_verified=True)

    def _register_failure(self, user: User, now: datetime, factor: str) -> None:
        """Compte un échec et verrouille le compte si le seuil est dépassé."""
        user.failed_attempts += 1
        delay = lockout.lock_delay(user.failed_attempts)
        details: dict[str, object] = {"factor": factor, "failed_attempts": user.failed_attempts}
        if delay is not None:
            user.locked_until = now + delay
            details["locked_seconds"] = int(delay.total_seconds())
            self._db.execute(delete(SessionRow).where(SessionRow.user_id == user.id))
        self._audit(user.username, "auth.login.failure", f"user:{user.id}", details)

    def _audit(
        self, actor: str, action: str, target: str, details: Mapping[str, object] | None = None
    ) -> None:
        """Ajoute un événement au journal d'audit applicatif."""
        audit_log.append_event(
            self._db, self._clock, actor=actor, action=action, target=target, details=details
        )
