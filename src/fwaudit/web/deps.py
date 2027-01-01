"""Dépendances FastAPI : état de l'application, session de base, contexte d'authentification.

Le contrôle d'accès est fait **côté serveur, à chaque requête** : les dépendances
:func:`full_context` et :func:`require` refusent l'accès avant que le code de la route s'exécute.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session, sessionmaker

from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext, AuthService
from fwaudit.core.clock import Clock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import PermissionDeniedError
from fwaudit.web.security import cookie_name, csrf_token_for
from fwaudit.web.throttle import LoginThrottle


@dataclass(frozen=True, slots=True)
class AppState:
    """Objets partagés par toutes les requêtes (injectés à la création de l'application)."""

    settings: Settings
    session_factory: sessionmaker[Session]
    clock: Clock
    box: SecretBox
    templates: Jinja2Templates
    throttle: LoginThrottle


class RedirectTo(Exception):  # noqa: N818 - signal de contrôle, pas une erreur
    """Interrompt une requête par une redirection (vers la connexion, le MFA…)."""

    def __init__(self, url: str) -> None:
        """Mémorise l'URL de destination."""
        super().__init__(url)
        self.url = url


def app_state(request: Request) -> AppState:
    """Retourne l'état partagé de l'application."""
    state: AppState = request.app.state.fw
    return state


State = Annotated[AppState, Depends(app_state)]


def db_session(state: State) -> Iterator[Session]:
    """Ouvre une session de base par requête ; annule toute transaction non validée en sortie."""
    with state.session_factory() as session:
        try:
            yield session
        finally:
            session.rollback()


Db = Annotated[Session, Depends(db_session)]


def session_token(request: Request, state: State) -> str | None:
    """Lit le jeton de session dans le cookie."""
    return request.cookies.get(cookie_name(secure=state.settings.cookie_secure))


Token = Annotated[str | None, Depends(session_token)]


def auth_service(db: Db, state: State) -> AuthService:
    """Construit le service d'authentification de la requête."""
    return AuthService(db, state.clock, state.box, state.settings)


Auth = Annotated[AuthService, Depends(auth_service)]


def optional_context(auth: Auth, token: Token, db: Db) -> AuthContext | None:
    """Contexte d'authentification de la requête, ``None`` si non connecté."""
    ctx = auth.resolve(token)
    db.commit()  # mise à jour de last_seen_at, ou purge d'une session expirée
    return ctx


def full_context(ctx: Annotated[AuthContext | None, Depends(optional_context)]) -> AuthContext:
    """Exige une session complète ; redirige vers l'étape de connexion manquante sinon."""
    if ctx is None:
        raise RedirectTo("/login")
    if not ctx.mfa_verified:
        raise RedirectTo("/login/mfa" if ctx.totp_enabled else "/login/mfa/setup")
    if ctx.must_change_password:
        raise RedirectTo("/account/password")
    return ctx


Ctx = Annotated[AuthContext, Depends(full_context)]


@dataclass(frozen=True, slots=True)
class WebRequest:
    """Regroupe ce dont une page a besoin : requête, état, base, jeton de session.

    Attributes:
        request: Requête HTTP.
        state: État partagé de l'application.
        db: Session de base de données de la requête.
        token: Jeton de session (cookie), ``None`` si absent.
    """

    request: Request
    state: AppState
    db: Session
    token: str | None

    def render(
        self,
        template: str,
        *,
        ctx: AuthContext | None = None,
        status_code: int = 200,
        **variables: Any,
    ) -> HTMLResponse:
        """Rend ``template`` avec le contexte utilisateur et le jeton CSRF de la session."""
        context = {
            "ctx": ctx,
            "csrf_token": csrf_token_for(self.token) if self.token else "",
            "now": self.state.clock.now(),
            **variables,
        }
        return self.state.templates.TemplateResponse(
            self.request, template, context, status_code=status_code
        )


def web_request(request: Request, state: State, db: Db, token: Token) -> WebRequest:
    """Construit le :class:`WebRequest` de la requête courante."""
    return WebRequest(request, state, db, token)


Web = Annotated[WebRequest, Depends(web_request)]


def require(permission: Permission) -> Callable[[AuthContext], AuthContext]:
    """Fabrique une dépendance exigeant une permission **globale** (ex. administration)."""

    def checker(ctx: Ctx) -> AuthContext:
        if not ctx.can(permission):
            raise PermissionDeniedError(permission.value)
        return ctx

    return checker
