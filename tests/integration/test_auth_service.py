"""Tests d'intégration du service d'authentification."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.auth import lockout
from fwaudit.auth.passwords import hash_password
from fwaudit.auth.rbac import Permission, Role
from fwaudit.auth.service import AuthService
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import AuthenticationError, PermissionDeniedError, ValidationError
from fwaudit.db.models import AuditEventRow, SessionRow, User

from .helpers import PASSWORD, current_code, full_login, make_user

pytestmark = pytest.mark.integration


@pytest.fixture
def svc(db: Session, clock: FixedClock, box: SecretBox, settings: Settings) -> AuthService:
    return AuthService(db, clock, box, settings)


def _actions(db: Session) -> list[str]:
    return list(db.scalars(select(AuditEventRow.action).order_by(AuditEventRow.seq)))


def test_full_login_with_enrollment(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "alice", role=Role.ADMIN)
    pending = svc.login("ALICE", PASSWORD)  # insensible à la casse
    ctx = svc.resolve(pending)
    assert ctx is not None
    assert not ctx.fully_authenticated
    assert not ctx.can(Permission.MANAGE_USERS)  # session partielle : aucun droit
    secret = svc.start_totp_enrollment(pending)
    token = svc.confirm_totp_enrollment(pending, current_code(secret, clock))
    assert token != pending  # renouvellement du jeton
    assert svc.resolve(pending) is None
    ctx = svc.resolve(token)
    assert ctx is not None
    assert ctx.fully_authenticated
    assert ctx.is_admin
    ctx.require(Permission.MANAGE_USERS)
    with pytest.raises(PermissionDeniedError):
        ctx.require(Permission.CONFIG_VIEW, "/1/")
    assert _actions(db)[-2:] == ["auth.login.password_ok", "auth.mfa.enrolled"]


def test_second_login_uses_totp_and_rejects_replay(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "bob")
    _, _, secret = full_login(svc, "bob", clock, box)
    clock.advance(60)
    pending = svc.login("bob", PASSWORD)
    with pytest.raises(AuthenticationError):
        svc.start_totp_enrollment(pending)  # déjà enrôlé
    code = current_code(secret, clock)
    token = svc.verify_totp(pending, code)
    assert svc.resolve(token) is not None
    pending2 = svc.login("bob", PASSWORD)
    with pytest.raises(AuthenticationError):
        svc.verify_totp(pending2, code)  # rejeu du même code


def test_verify_totp_requires_enrollment(svc: AuthService, db: Session) -> None:
    make_user(db, "carol")
    pending = svc.login("carol", PASSWORD)
    with pytest.raises(AuthenticationError):
        svc.verify_totp(pending, "123456")
    with pytest.raises(AuthenticationError):
        svc.confirm_totp_enrollment(pending, "123456")  # pas de secret généré


def test_unknown_user_and_bad_password(svc: AuthService, db: Session) -> None:
    make_user(db, "dave")
    with pytest.raises(AuthenticationError):
        svc.login("inconnu", PASSWORD)
    with pytest.raises(AuthenticationError):
        svc.login("dave", "mauvais mot de passe")
    user = db.scalars(select(User).where(User.username == "dave")).one()
    assert user.failed_attempts == 1
    assert "auth.login.failure" in _actions(db)


def test_progressive_lockout(svc: AuthService, db: Session, clock: FixedClock) -> None:
    make_user(db, "erin")
    for _ in range(lockout.FREE_ATTEMPTS + 1):
        with pytest.raises(AuthenticationError):
            svc.login("erin", "mauvais mot de passe")
    with pytest.raises(AuthenticationError):
        svc.login("erin", PASSWORD)  # verrouillé, même avec le bon mot de passe
    clock.advance(lockout.BASE_DELAY_SECONDS + 1)
    assert svc.login("erin", PASSWORD)


def test_totp_failures_count_toward_lockout(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "frank")
    full_login(svc, "frank", clock, box)
    pending = svc.login("frank", PASSWORD)
    for _ in range(lockout.FREE_ATTEMPTS + 1):
        with pytest.raises(AuthenticationError):
            svc.verify_totp(pending, "000000")
    user = db.scalars(select(User).where(User.username == "frank")).one()
    assert user.locked_until is not None


def test_inactive_user_cannot_login(svc: AuthService, db: Session) -> None:
    user = make_user(db, "gina")
    user.is_active = False
    with pytest.raises(AuthenticationError):
        svc.login("gina", PASSWORD)


def test_session_idle_and_absolute_expiry(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox, settings: Settings
) -> None:
    make_user(db, "hugo")
    token, _, _ = full_login(svc, "hugo", clock, box)
    clock.advance(settings.session_idle_minutes * 60 + 1)
    assert svc.resolve(token) is None  # inactivité
    clock.advance(120)
    pending = svc.login("hugo", PASSWORD)
    clock.advance(6 * 60)
    assert svc.resolve(pending) is None  # session partielle : 5 minutes au plus


def test_absolute_expiry(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox, settings: Settings
) -> None:
    make_user(db, "iris")
    token, _, _ = full_login(svc, "iris", clock, box)
    for _ in range(settings.session_absolute_hours * 6):
        clock.advance(10 * 60)
        if svc.resolve(token) is None:
            break
    else:
        pytest.fail("la session aurait dû expirer")


def test_logout_and_garbage_tokens(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "jack")
    token, _, _ = full_login(svc, "jack", clock, box)
    svc.logout(token)
    assert svc.resolve(token) is None
    svc.logout(token)  # idempotent
    svc.logout(None)
    assert svc.resolve(None) is None
    assert svc.resolve("inexistant") is None
    assert "auth.logout" in _actions(db)


def test_change_password(svc: AuthService, db: Session, clock: FixedClock, box: SecretBox) -> None:
    make_user(db, "kate", must_change=True)
    token, ctx, _ = full_login(svc, "kate", clock, box)
    assert not ctx.fully_authenticated
    with pytest.raises(ValidationError, match="actuel"):
        svc.change_password(ctx, "faux", "nouvelle phrase de passe")
    with pytest.raises(ValidationError, match="différent"):
        svc.change_password(ctx, PASSWORD, PASSWORD)
    with pytest.raises(ValidationError):
        svc.change_password(ctx, PASSWORD, "court")
    svc.change_password(ctx, PASSWORD, "nouvelle phrase de passe")
    ctx = svc.resolve(token)
    assert ctx is not None
    assert ctx.fully_authenticated


def test_weak_hash_is_upgraded_on_login(svc: AuthService, db: Session) -> None:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: PLC0415

    user = make_user(db, "liam")
    weak = Argon2id(salt=b"0123456789abcdef", length=32, iterations=1, lanes=1, memory_cost=1024)
    user.password_hash = weak.derive_phc_encoded(PASSWORD.encode())
    svc.login("liam", PASSWORD)
    assert user.password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert user.password_hash != hash_password(PASSWORD)


def test_lockout_revokes_sessions(
    svc: AuthService, db: Session, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "mia")
    full_login(svc, "mia", clock, box)
    for _ in range(lockout.FREE_ATTEMPTS + 1):
        with pytest.raises(AuthenticationError):
            svc.login("mia", "mauvais mot de passe")
    db.expire_all()
    user = db.scalars(select(User).where(User.username == "mia")).one()
    assert db.scalars(select(SessionRow).where(SessionRow.user_id == user.id)).first() is None
