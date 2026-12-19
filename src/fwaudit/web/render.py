"""Outils de rendu : templates, contrôle CSRF, redirections et cookie de session."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from fwaudit.auth.tokens import tokens_match
from fwaudit.core.config import Settings
from fwaudit.core.errors import PermissionDeniedError
from fwaudit.web.i18n import translate
from fwaudit.web.security import cookie_name, csrf_token_for

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"
# Premier caractère imprimable ASCII : en dessous, caractères de contrôle (CR, LF, tabulation…).
FIRST_PRINTABLE = 0x20


class CsrfForm(BaseModel):
    """Base des formulaires modifiants : porte le jeton CSRF ; champs inconnus refusés."""

    model_config = ConfigDict(extra="forbid", str_max_length=256)

    csrf_token: str = Field(default="", max_length=128)


def make_templates() -> Jinja2Templates:
    """Crée l'environnement Jinja2 (autoescape actif) avec la fonction de traduction ``_``."""
    templates = Jinja2Templates(directory=TEMPLATES_DIR)
    templates.env.globals["_"] = translate
    return templates


def check_csrf(token: str | None, submitted: str | None) -> None:
    """Vérifie le jeton CSRF d'un formulaire.

    Raises:
        PermissionDeniedError: jeton absent ou incorrect.
    """
    if token is None or not tokens_match(csrf_token_for(token), submitted):
        raise PermissionDeniedError("csrf")


def is_local_path(url: str) -> bool:
    r"""Indique si ``url`` est un chemin local à l'application (ni schéma, ni hôte).

    Refuse les formes détournables vers un autre site : ``//hote``, ``/\hote``,
    ``https://…``, caractères de contrôle.
    """
    if not url.startswith("/") or url.startswith(("//", "/\\")):
        return False
    if any(ord(char) < FIRST_PRINTABLE or char == "\\" for char in url):
        return False
    parts = urlsplit(url)
    return not parts.scheme and not parts.netloc


def redirect(url: str) -> RedirectResponse:
    """Redirection après POST (motif POST/redirection/GET), limitée aux chemins locaux.

    Raises:
        ValueError: ``url`` n'est pas un chemin local (protection contre la redirection ouverte).
    """
    if not is_local_path(url):
        raise ValueError("redirection vers une cible non locale refusée")
    return RedirectResponse(url, status_code=303)


def with_session_cookie(response: RedirectResponse, settings: Settings, token: str) -> None:
    """Place le cookie de session : ``HttpOnly``, ``SameSite=Strict``, ``Secure`` en HTTPS."""
    response.set_cookie(
        cookie_name(secure=settings.cookie_secure),
        token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def without_session_cookie(response: RedirectResponse, settings: Settings) -> None:
    """Supprime le cookie de session."""
    response.delete_cookie(
        cookie_name(secure=settings.cookie_secure),
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )
