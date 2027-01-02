"""Assemblage de l'application FastAPI (interface web et API)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from anyio import to_thread
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session, sessionmaker

from fwaudit import __version__
from fwaudit.api import audits as api_audits
from fwaudit.api import imports as api_imports
from fwaudit.api import v1
from fwaudit.core.clock import Clock, SystemClock
from fwaudit.core.config import Settings
from fwaudit.core.crypto import SecretBox
from fwaudit.core.errors import NotFoundError, PermissionDeniedError, ValidationError
from fwaudit.web import (
    routes_admin,
    routes_audits,
    routes_auth,
    routes_editing,
    routes_explore,
    routes_findings,
    routes_imports,
    routes_levels,
    routes_main,
)
from fwaudit.web.deps import AppState, RedirectTo
from fwaudit.web.i18n import translate
from fwaudit.web.render import STATIC_DIR, make_templates, redirect
from fwaudit.web.security import SecurityHeadersMiddleware
from fwaudit.web.throttle import LoginThrottle

# Une requête qui attend le verrou d'écriture de SQLite occupe un thread, et celle qui le détient a
# besoin d'un thread pour se terminer : il en faut plus que de requêtes admises à la fois.
MAX_CONCURRENCY = 100
WORKER_THREADS = MAX_CONCURRENCY + 20


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Dimensionne le groupe de threads au démarrage."""
    to_thread.current_default_thread_limiter().total_tokens = WORKER_THREADS
    yield


def create_app(
    settings: Settings,
    session_factory: sessionmaker[Session],
    box: SecretBox,
    clock: Clock | None = None,
) -> FastAPI:
    """Crée l'application web.

    Args:
        settings: Paramètres validés.
        session_factory: Fabrique de sessions de base de données.
        box: Chiffrement des secrets (clé maîtresse).
        clock: Horloge (système par défaut).

    Returns:
        L'application FastAPI prête à être servie par Uvicorn.
    """
    # Pas de documentation interactive : /docs et /redoc chargent du JavaScript depuis un CDN (C5).
    app = FastAPI(
        title="fwaudit",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
        lifespan=_lifespan,
    )
    templates = make_templates()
    now = clock or SystemClock()
    app.state.fw = AppState(settings, session_factory, now, box, templates, LoginThrottle(now))
    app.add_middleware(
        SecurityHeadersMiddleware, upload_max_bytes=settings.max_config_mb * 1024 * 1024
    )
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    for module in (
        routes_auth,
        routes_main,
        routes_admin,
        routes_imports,
        routes_audits,
        routes_findings,
        routes_levels,
        routes_explore,
        routes_editing,
        v1,
        api_imports,
        api_audits,
    ):
        app.include_router(module.router)
    _install_error_handlers(app)
    return app


def _error(request: Request, status: int, message: str) -> Response:
    """Réponse d'erreur : JSON pour l'API, page HTML sinon. Jamais de détail technique."""
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": message}, status_code=status)
    state: AppState = request.app.state.fw
    # Page d'erreur sans session : jeton CSRF vide (aucun formulaire modifiant n'y figure).
    context = {"ctx": None, "csrf_token": "", "message": message}  # nosec B105
    return state.templates.TemplateResponse(request, "error.html", context, status_code=status)


def _install_error_handlers(app: FastAPI) -> None:
    """Traduit les exceptions métier en réponses HTTP."""

    @app.exception_handler(RedirectTo)
    async def _redirect(request: Request, exc: RedirectTo) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "authentification requise"}, status_code=401)
        if "HX-Request" in request.headers:
            # Une redirection suivie par HTMX insérerait la page de connexion dans le tableau.
            return Response(status_code=204, headers={"HX-Redirect": exc.url})
        return redirect(exc.url)

    @app.exception_handler(PermissionDeniedError)
    async def _forbidden(request: Request, exc: PermissionDeniedError) -> Response:
        return _error(request, 403, translate("error.403"))

    @app.exception_handler(NotFoundError)
    async def _not_found(request: Request, exc: NotFoundError) -> Response:
        return _error(request, 404, translate("error.404"))

    @app.exception_handler(ValidationError)
    async def _invalid(request: Request, exc: ValidationError) -> Response:
        return _error(request, 400, str(exc))

    @app.exception_handler(RequestValidationError)
    async def _bad_request(request: Request, exc: RequestValidationError) -> Response:
        return _error(request, 400, translate("error.400"))
