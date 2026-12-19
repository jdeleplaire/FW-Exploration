"""Tests d'intégration du service d'administration (utilisateurs, rôles, périmètres, journal)."""

from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from fwaudit.auth.admin import AdminService, create_initial_admin
from fwaudit.auth.rbac import Permission, Role
from fwaudit.auth.service import AuthContext, AuthService
from fwaudit.core.clock import FixedClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from fwaudit.db.models import AuditEventRow, User

from .helpers import PASSWORD, full_login, make_user

pytestmark = pytest.mark.integration
TEMP = "mot de passe temporaire"


@pytest.fixture
def auth(db: Session, clock: FixedClock, box: SecretBox, settings: Settings) -> AuthService:
    return AuthService(db, clock, box, settings)


@pytest.fixture
def admin_ctx(db: Session, auth: AuthService, clock: FixedClock, box: SecretBox) -> AuthContext:
    create_initial_admin(db, clock, username="root-admin", display_name="Admin", password=PASSWORD)
    return full_login(auth, "root-admin", clock, box)[1]


@pytest.fixture
def admin(db: Session, clock: FixedClock, admin_ctx: AuthContext) -> AdminService:
    return AdminService(db, clock, admin_ctx)


def test_initial_admin_only_once(db: Session, clock: FixedClock, admin_ctx: AuthContext) -> None:
    assert admin_ctx.is_admin
    with pytest.raises(ValidationError, match="existe déjà"):
        create_initial_admin(db, clock, username="other", display_name="O", password=PASSWORD)


def test_create_user_and_validation(admin: AdminService) -> None:
    user = admin.create_user("Nouvel.Utilisateur", "Nouvel Utilisateur", TEMP)
    assert user.username == "nouvel.utilisateur"
    assert user.must_change_password
    with pytest.raises(ValidationError, match="déjà utilisé"):
        admin.create_user("NOUVEL.UTILISATEUR", "Doublon", TEMP)
    with pytest.raises(ValidationError, match="Identifiant invalide"):
        admin.create_user("x", "Trop court", TEMP)
    with pytest.raises(ValidationError, match="Nom affiché"):
        admin.create_user("sans-nom", "  ", TEMP)
    with pytest.raises(ValidationError):
        admin.create_user("faible", "Faible", "court")
    assert [u.username for u in admin.list_users()] == ["nouvel.utilisateur", "root-admin"]


def test_perimeter_hierarchy(admin: AdminService) -> None:
    client = admin.create_perimeter("Client A", None)
    site = admin.create_perimeter("Site 1", client.id)
    project = admin.create_perimeter("Projet X", site.id)
    assert (client.kind, site.kind, project.kind) == ("client", "site", "project")
    assert project.path == f"/{client.id}/{site.id}/{project.id}/"
    with pytest.raises(ValidationError, match="projet"):
        admin.create_perimeter("Trop profond", project.id)
    with pytest.raises(ValidationError, match="existe déjà"):
        admin.create_perimeter("client a", None)
    with pytest.raises(ValidationError, match="obligatoire"):
        admin.create_perimeter(" ", None)
    with pytest.raises(NotFoundError):
        admin.create_perimeter("Orphelin", 999_999)
    assert [p.name for p in admin.list_perimeters()] == ["Client A", "Site 1", "Projet X"]


def test_grant_revoke_and_effective_permissions(
    admin: AdminService, db: Session, auth: AuthService, clock: FixedClock, box: SecretBox
) -> None:
    client = admin.create_perimeter("Client B", None)
    site = admin.create_perimeter("Site 2", client.id)
    other = admin.create_perimeter("Client C", None)
    make_user(db, "auditrice")
    user = db.scalars(select(User).where(User.username == "auditrice")).one()
    binding = admin.grant(user.id, Role.AUDITOR, site.id)
    with pytest.raises(ValidationError, match="existe déjà"):
        admin.grant(user.id, Role.AUDITOR, site.id)
    with pytest.raises(ValidationError, match="global"):
        admin.grant(user.id, Role.ADMIN, site.id)
    with pytest.raises(ValidationError, match="global"):
        admin.grant(user.id, Role.READER, None)
    with pytest.raises(NotFoundError):
        admin.grant(user.id, Role.READER, 999_999)
    ctx = full_login(auth, "auditrice", clock, box)[1]
    assert ctx.can(Permission.CONFIG_IMPORT, site.path)
    assert not ctx.can(Permission.CONFIG_IMPORT, client.path)
    assert not ctx.can(Permission.CONFIG_VIEW, other.path)
    assert not ctx.can(Permission.MANAGE_USERS)
    admin.revoke(binding.id)
    with pytest.raises(NotFoundError):
        admin.revoke(binding.id)


def test_no_self_escalation(admin: AdminService, admin_ctx: AuthContext) -> None:
    client = admin.create_perimeter("Client D", None)
    with pytest.raises(PermissionDeniedError):
        admin.grant(admin_ctx.user_id, Role.AUDITOR, client.id)
    own = admin.get_user(admin_ctx.user_id).bindings[0]
    with pytest.raises(PermissionDeniedError):
        admin.revoke(own.id)
    with pytest.raises(PermissionDeniedError):
        admin.set_active(admin_ctx.user_id, active=False)


def test_account_operations(
    admin: AdminService, db: Session, auth: AuthService, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "operateur")
    user = db.scalars(select(User).where(User.username == "operateur")).one()
    token = full_login(auth, "operateur", clock, box)[0]
    admin.reset_mfa(user.id)
    assert not user.totp_enabled
    assert auth.resolve(token) is None  # sessions fermées
    admin.reset_password(user.id, TEMP)
    assert user.must_change_password
    with pytest.raises(ValidationError):
        admin.reset_password(user.id, "court")
    user.failed_attempts, user.locked_until = 9, clock.now()
    admin.unlock(user.id)
    assert user.failed_attempts == 0
    assert user.locked_until is None
    admin.set_active(user.id, active=False)
    with pytest.raises(AuthenticationError):
        auth.login("operateur", TEMP)
    admin.set_active(user.id, active=True)
    assert auth.login("operateur", TEMP)
    with pytest.raises(NotFoundError):
        admin.get_user(999_999)


def test_non_admin_is_refused(
    db: Session, auth: AuthService, clock: FixedClock, box: SecretBox
) -> None:
    make_user(db, "lecteur", role=None)
    ctx = full_login(auth, "lecteur", clock, box)[1]
    svc = AdminService(db, clock, ctx)
    for call in (
        svc.list_users,
        svc.list_perimeters,
        svc.audit_events,
        svc.verify_audit_log,
        lambda: svc.create_user("x-y", "X", TEMP),
        lambda: svc.create_perimeter("P", None),
        lambda: svc.revoke(1),
    ):
        with pytest.raises(PermissionDeniedError):
            call()


def test_audit_log_is_chained_verifiable_and_append_only(admin: AdminService, db: Session) -> None:
    admin.create_perimeter("Client E", None)
    events = admin.audit_events(limit=5)
    assert events[0].action == "admin.perimeter.created"
    assert events[0].prev_hash == events[1].hash
    result = admin.verify_audit_log()
    assert result.valid
    assert result.checked >= 3
    for statement in (
        "UPDATE audit_events SET actor = 'mallory'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ):
        with pytest.raises(DBAPIError, match="ajout seul"), db.begin_nested():
            db.execute(text(statement))
    assert db.scalar(select(AuditEventRow.actor).order_by(AuditEventRow.seq)) != "mallory"
