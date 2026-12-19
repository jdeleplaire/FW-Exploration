"""Outils communs aux tests d'intégration."""

from __future__ import annotations

import base64

from sqlalchemy.orm import Session

from fwaudit.auth import totp
from fwaudit.auth.rbac import Role
from fwaudit.auth.service import AuthContext, AuthService
from fwaudit.core.clock import FixedClock
from fwaudit.core.crypto import SecretBox
from fwaudit.db.models import RoleBindingRow, User

PASSWORD = "une phrase de passe solide"  # noqa: S105 - mot de passe de test synthétique


def current_code(secret: str, clock: FixedClock) -> str:
    """Code TOTP valide à l'instant de ``clock``."""
    padding = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret + padding)
    return totp.hotp(key, totp.time_step(clock.now().timestamp()))


def make_user(
    db: Session,
    username: str,
    *,
    role: Role | None = None,
    perimeter_id: int | None = None,
    must_change: bool = False,
) -> User:
    """Crée directement un utilisateur (mot de passe :data:`PASSWORD`)."""
    from fwaudit.auth.passwords import hash_password  # noqa: PLC0415

    user = User(
        username=username,
        display_name=username.title(),
        password_hash=hash_password(PASSWORD),
        must_change_password=must_change,
        totp_enabled=False,
        failed_attempts=0,
        is_active=True,
    )
    db.add(user)
    db.flush()
    if role is not None:
        db.add(RoleBindingRow(user_id=user.id, role=role.value, perimeter_id=perimeter_id))
        db.flush()
        db.refresh(user)
    return user


def full_login(
    svc: AuthService, username: str, clock: FixedClock, box: SecretBox
) -> tuple[str, AuthContext, str]:
    """Connexion complète avec enrôlement TOTP ; retourne (jeton, contexte, secret TOTP)."""
    pending = svc.login(username, PASSWORD)
    secret = svc.start_totp_enrollment(pending)
    token = svc.confirm_totp_enrollment(pending, current_code(secret, clock))
    ctx = svc.resolve(token)
    assert ctx is not None
    return token, ctx, secret
