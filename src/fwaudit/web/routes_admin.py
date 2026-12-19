"""Pages d'administration : utilisateurs, attributions, périmètres, journal d'audit.

Toutes les routes exigent la permission globale correspondante (dépendance :func:`require`), puis
le service d'administration la revérifie : défense en profondeur.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import Field

from fwaudit.auth.admin import AdminService
from fwaudit.auth.rbac import Permission, Role
from fwaudit.auth.service import AuthContext
from fwaudit.core.audit_trail import ChainVerification
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import RoleBindingRow
from fwaudit.web.deps import Web, require
from fwaudit.web.render import CsrfForm, check_csrf, redirect

router = APIRouter(prefix="/admin")
Admin = Annotated[AuthContext, Depends(require(Permission.MANAGE_USERS))]
Auditor = Annotated[AuthContext, Depends(require(Permission.VIEW_AUDIT_LOG))]
PAGE_SIZE = 50


class NewUserForm(CsrfForm):
    """Création d'un compte."""

    username: str = Field(max_length=64)
    display_name: str = Field(max_length=128)
    temporary_password: str = Field(max_length=256)


class GrantForm(CsrfForm):
    """Attribution d'un rôle ; ``perimeter_id`` vide pour le rôle global ``admin``."""

    role: Role
    perimeter_id: int | None = None


class TemporaryPasswordForm(CsrfForm):
    """Attribution d'un mot de passe temporaire."""

    temporary_password: str = Field(max_length=256)


class PerimeterForm(CsrfForm):
    """Création d'un périmètre ; ``parent_id`` vide pour un nouveau client."""

    name: str = Field(max_length=128)
    parent_id: int | None = None


def _service(web: Web, ctx: AuthContext) -> AdminService:
    return AdminService(web.db, web.state.clock, ctx)


def _users_page(web: Web, ctx: AuthContext, **extra: Any) -> Response:
    users = _service(web, ctx).list_users()
    return web.render("admin/users.html", ctx=ctx, users=users, **extra)


def _user_page(web: Web, ctx: AuthContext, user_id: int, **extra: Any) -> Response:
    svc = _service(web, ctx)
    return web.render(
        "admin/user.html",
        ctx=ctx,
        user=svc.get_user(user_id),
        roles=[r.value for r in Role],
        perimeters=svc.list_perimeters(),
        **extra,
    )


def _perimeters_page(web: Web, ctx: AuthContext, **extra: Any) -> Response:
    perimeters = _service(web, ctx).list_perimeters()
    return web.render("admin/perimeters.html", ctx=ctx, perimeters=perimeters, **extra)


def user_url(user_id: int) -> str:
    """Chemin de la fiche d'un compte, cible des redirections après action.

    Construit par concaténation derrière un préfixe constant : la valeur ne peut pas changer
    l'hôte de destination (motif reconnu par CodeQL, règle ``py/url-redirection``).
    """
    return "/admin/users/" + str(int(user_id))


def _apply(
    web: Web, action: Callable[[], object], on_error: Callable[[str], Response], success_url: str
) -> Response:
    """Exécute ``action`` : validation et redirection, ou annulation et page d'erreur."""
    try:
        action()
    except ValidationError as exc:
        web.db.rollback()
        return on_error(str(exc))
    web.db.commit()
    return redirect(success_url)


@router.get("/users", response_class=HTMLResponse)
def users(web: Web, ctx: Admin) -> Response:
    """Liste des comptes et formulaire de création."""
    return _users_page(web, ctx)


@router.post("/users")
def create_user(web: Web, ctx: Admin, form: Annotated[NewUserForm, Form()]) -> Response:
    """Crée un compte avec un mot de passe temporaire."""
    check_csrf(web.token, form.csrf_token)
    try:
        user = _service(web, ctx).create_user(
            form.username, form.display_name, form.temporary_password
        )
    except ValidationError as exc:
        web.db.rollback()
        return _users_page(web, ctx, error=str(exc), status_code=400)
    web.db.commit()
    return redirect(user_url(user.id))


@router.get("/users/{user_id}", response_class=HTMLResponse)
def user_detail(web: Web, ctx: Admin, user_id: int) -> Response:
    """Détail d'un compte : attributions et actions."""
    return _user_page(web, ctx, user_id)


@router.post("/users/{user_id}/grant")
def grant(web: Web, ctx: Admin, user_id: int, form: Annotated[GrantForm, Form()]) -> Response:
    """Attribue un rôle à un compte."""
    check_csrf(web.token, form.csrf_token)
    return _apply(
        web,
        lambda: _service(web, ctx).grant(user_id, form.role, form.perimeter_id),
        lambda msg: _user_page(web, ctx, user_id, error=msg, status_code=400),
        user_url(user_id),
    )


@router.post("/bindings/{binding_id}/revoke")
def revoke(web: Web, ctx: Admin, binding_id: int, form: Annotated[CsrfForm, Form()]) -> Response:
    """Retire une attribution de rôle."""
    check_csrf(web.token, form.csrf_token)
    binding = web.db.get(RoleBindingRow, binding_id)
    user_id = binding.user_id if binding else 0
    _service(web, ctx).revoke(binding_id)
    web.db.commit()
    return redirect(user_url(user_id))


@router.post("/users/{user_id}/reset-password")
def reset_password(
    web: Web, ctx: Admin, user_id: int, form: Annotated[TemporaryPasswordForm, Form()]
) -> Response:
    """Attribue un mot de passe temporaire à un compte."""
    check_csrf(web.token, form.csrf_token)
    return _apply(
        web,
        lambda: _service(web, ctx).reset_password(user_id, form.temporary_password),
        lambda msg: _user_page(web, ctx, user_id, error=msg, status_code=400),
        user_url(user_id),
    )


@router.post("/users/{user_id}/{action}")
def user_action(
    web: Web, ctx: Admin, user_id: int, action: str, form: Annotated[CsrfForm, Form()]
) -> Response:
    """Actions simples sur un compte : réinitialiser le MFA, déverrouiller, (dés)activer."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    actions: dict[str, Callable[[], None]] = {
        "reset-mfa": lambda: svc.reset_mfa(user_id),
        "unlock": lambda: svc.unlock(user_id),
        "disable": lambda: svc.set_active(user_id, active=False),
        "enable": lambda: svc.set_active(user_id, active=True),
    }
    if action not in actions:
        raise ValidationError("Action inconnue.")
    actions[action]()
    web.db.commit()
    return redirect(user_url(user_id))


@router.get("/perimeters", response_class=HTMLResponse)
def perimeters(web: Web, ctx: Admin) -> Response:
    """Arborescence des périmètres et formulaire de création."""
    return _perimeters_page(web, ctx)


@router.post("/perimeters")
def create_perimeter(web: Web, ctx: Admin, form: Annotated[PerimeterForm, Form()]) -> Response:
    """Crée un client, un site ou un projet."""
    check_csrf(web.token, form.csrf_token)
    return _apply(
        web,
        lambda: _service(web, ctx).create_perimeter(form.name, form.parent_id),
        lambda msg: _perimeters_page(web, ctx, error=msg, status_code=400),
        "/admin/perimeters",
    )


def _audit_page(
    web: Web, ctx: AuthContext, page: int, verification: ChainVerification | None = None
) -> Response:
    events = _service(web, ctx).audit_events(limit=PAGE_SIZE + 1, offset=(page - 1) * PAGE_SIZE)
    return web.render(
        "admin/audit.html",
        ctx=ctx,
        events=events[:PAGE_SIZE],
        has_next=len(events) > PAGE_SIZE,
        page=page,
        verification=verification,
    )


@router.get("/audit", response_class=HTMLResponse)
def audit(web: Web, ctx: Auditor, page: Annotated[int, Query(ge=1, le=100_000)] = 1) -> Response:
    """Journal d'audit applicatif, paginé."""
    return _audit_page(web, ctx, page)


@router.post("/audit/verify", response_class=HTMLResponse)
def audit_verify(web: Web, ctx: Auditor, form: Annotated[CsrfForm, Form()]) -> Response:
    """Vérifie l'intégrité de la chaîne du journal et affiche le résultat."""
    check_csrf(web.token, form.csrf_token)
    result = _service(web, ctx).verify_audit_log()
    web.db.commit()
    return _audit_page(web, ctx, 1, verification=result)
