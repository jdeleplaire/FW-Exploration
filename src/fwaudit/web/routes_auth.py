"""Pages de connexion, de second facteur, de déconnexion et de changement de mot de passe.

Rappel du contrat de :mod:`fwaudit.auth.service` : après un échec d'authentification, la
transaction est **validée** pour conserver le compteur d'échecs et la trace dans le journal.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from fwaudit.auth import totp
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import AuthenticationError, ValidationError
from fwaudit.web.deps import Auth, RedirectTo, Web, optional_context
from fwaudit.web.i18n import translate
from fwaudit.web.render import (
    CsrfForm,
    check_csrf,
    redirect,
    with_session_cookie,
    without_session_cookie,
)

router = APIRouter()
MaybeCtx = Annotated[AuthContext | None, Depends(optional_context)]


class LoginForm(BaseModel):
    """Formulaire de connexion (pas encore de session, donc pas de jeton CSRF)."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class CodeForm(CsrfForm):
    """Formulaire de saisie d'un code TOTP."""

    code: str = Field(max_length=16)


class PasswordForm(CsrfForm):
    """Formulaire de changement de mot de passe."""

    current: str = Field(max_length=128)
    new: str = Field(max_length=256)
    confirm: str = Field(max_length=256)


def _pending(ctx: AuthContext | None, *, enrolled: bool) -> AuthContext:
    """Exige une session partielle dans l'état attendu ; redirige vers la bonne étape sinon."""
    if ctx is None:
        raise RedirectTo("/login")
    if ctx.mfa_verified:
        raise RedirectTo("/")
    if ctx.totp_enabled != enrolled:
        raise RedirectTo("/login/mfa" if ctx.totp_enabled else "/login/mfa/setup")
    return ctx


def _after_mfa(web: Web, auth: Auth, new_token: str) -> RedirectResponse:
    """Valide la transaction et redirige après le second facteur, avec le nouveau cookie."""
    ctx = auth.resolve(new_token)
    web.db.commit()
    response = redirect("/account/password" if ctx and ctx.must_change_password else "/")
    with_session_cookie(response, web.state.settings, new_token)
    return response


@router.get("/login", response_class=HTMLResponse)
def login_form(web: Web, ctx: MaybeCtx) -> Response:
    """Formulaire de connexion (redirige vers l'accueil si déjà connecté)."""
    if ctx is not None and ctx.mfa_verified:
        return redirect("/")
    return web.render("login.html")


@router.post("/login")
def login_submit(web: Web, auth: Auth, form: Annotated[LoginForm, Form()]) -> Response:
    """Vérifie identifiant et mot de passe ; ouvre une session partielle."""
    address = web.request.client.host if web.request.client else ""
    throttle = web.state.throttle
    if throttle.blocked(address):
        return web.render("login.html", error=translate("login.throttled"), status_code=429)
    try:
        token = auth.login(form.username, form.password)
    except AuthenticationError as exc:
        throttle.failed(address)
        web.db.commit()
        return web.render("login.html", error=str(exc), status_code=401)
    ctx = auth.resolve(token)
    web.db.commit()
    response = redirect("/login/mfa" if ctx and ctx.totp_enabled else "/login/mfa/setup")
    with_session_cookie(response, web.state.settings, token)
    return response


@router.get("/login/mfa", response_class=HTMLResponse)
def mfa_form(web: Web, ctx: MaybeCtx) -> Response:
    """Formulaire de saisie du code TOTP."""
    return web.render("mfa.html", ctx=_pending(ctx, enrolled=True))


@router.post("/login/mfa")
def mfa_submit(web: Web, auth: Auth, form: Annotated[CodeForm, Form()]) -> Response:
    """Valide le code TOTP et remplace la session partielle par une session complète."""
    check_csrf(web.token, form.csrf_token)
    ctx = _pending(auth.resolve(web.token), enrolled=True)
    try:
        new_token = auth.verify_totp(web.token or "", form.code)
    except AuthenticationError as exc:
        web.db.commit()
        return web.render("mfa.html", ctx=ctx, error=str(exc), status_code=401)
    return _after_mfa(web, auth, new_token)


@router.get("/login/mfa/setup", response_class=HTMLResponse)
def mfa_setup_form(web: Web, auth: Auth, ctx: MaybeCtx) -> Response:
    """Génère un secret TOTP et affiche les informations d'enrôlement."""
    pending = _pending(ctx, enrolled=False)
    secret = auth.start_totp_enrollment(web.token or "")
    web.db.commit()
    error = translate("mfa.code") if web.request.query_params.get("error") else None
    return web.render(
        "mfa_setup.html",
        ctx=pending,
        secret_grouped=" ".join(secret[i : i + 4] for i in range(0, len(secret), 4)),
        uri=totp.provisioning_uri(secret, account=pending.username),
        error=error,
    )


@router.post("/login/mfa/setup")
def mfa_setup_submit(
    web: Web, auth: Auth, ctx: MaybeCtx, form: Annotated[CodeForm, Form()]
) -> Response:
    """Confirme l'enrôlement par un premier code ; en cas d'échec, un nouveau secret est généré."""
    check_csrf(web.token, form.csrf_token)
    _pending(ctx, enrolled=False)
    try:
        new_token = auth.confirm_totp_enrollment(web.token or "", form.code)
    except AuthenticationError:
        web.db.commit()
        return redirect("/login/mfa/setup?error=1")
    return _after_mfa(web, auth, new_token)


@router.post("/logout")
def logout(web: Web, auth: Auth, form: Annotated[CsrfForm, Form()]) -> Response:
    """Ferme la session et supprime le cookie."""
    check_csrf(web.token, form.csrf_token)
    auth.logout(web.token)
    web.db.commit()
    response = redirect("/login")
    without_session_cookie(response, web.state.settings)
    return response


def _mfa_session(ctx: AuthContext | None) -> AuthContext:
    """Exige une session dont le second facteur est validé."""
    if ctx is None or not ctx.mfa_verified:
        raise RedirectTo("/login")
    return ctx


@router.get("/account/password", response_class=HTMLResponse)
def password_form(web: Web, ctx: MaybeCtx) -> Response:
    """Formulaire de changement de mot de passe (session avec MFA validé)."""
    return web.render("password.html", ctx=_mfa_session(ctx))


@router.post("/account/password")
def password_submit(
    web: Web, auth: Auth, ctx: MaybeCtx, form: Annotated[PasswordForm, Form()]
) -> Response:
    """Change le mot de passe de l'utilisateur connecté."""
    check_csrf(web.token, form.csrf_token)
    user = _mfa_session(ctx)
    try:
        if form.new != form.confirm:
            raise ValidationError(translate("password.mismatch"))
        auth.change_password(user, form.current, form.new)
    except ValidationError as exc:
        web.db.rollback()
        return web.render("password.html", ctx=user, error=str(exc), status_code=400)
    web.db.commit()
    return redirect("/")
