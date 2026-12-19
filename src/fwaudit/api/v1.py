"""API REST versionnée ``/api/v1`` (socle : santé et identité).

L'API s'appuie sur la même session et les mêmes contrôles d'accès que l'interface web. Les routes
qui modifient des données exigent l'en-tête ``X-CSRF-Token`` (valeur renvoyée par ``/me``).
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from fwaudit import __version__
from fwaudit.web.deps import Ctx, Token
from fwaudit.web.security import csrf_token_for

router = APIRouter(prefix="/api/v1", tags=["v1"])


class Health(BaseModel):
    """État de santé de l'application."""

    status: str
    version: str


class RoleOut(BaseModel):
    """Attribution de rôle exposée par l'API."""

    role: str
    perimeter_path: str | None


class Me(BaseModel):
    """Identité de l'utilisateur connecté."""

    username: str
    display_name: str
    roles: list[RoleOut]
    csrf_token: str


@router.get("/health")
def health() -> Health:
    """Sonde de santé (sans authentification, sans information sensible)."""
    return Health(status="ok", version=__version__)


@router.get("/me")
def me(ctx: Ctx, token: Token) -> Me:
    """Identité, attributions et jeton CSRF (en-tête ``X-CSRF-Token``) de l'utilisateur connecté."""
    return Me(
        csrf_token=csrf_token_for(token) if token else "",
        username=ctx.username,
        display_name=ctx.display_name,
        roles=[RoleOut(role=b.role.value, perimeter_path=b.perimeter_path) for b in ctx.bindings],
    )
