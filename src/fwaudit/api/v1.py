"""API REST versionnée ``/api/v1`` (socle : santé et identité).

L'API s'appuie sur la même session et les mêmes contrôles d'accès que l'interface web. Les routes
qui modifient des données viendront avec les phases suivantes et exigeront l'en-tête CSRF.
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from fwaudit import __version__
from fwaudit.web.deps import Ctx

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


@router.get("/health")
def health() -> Health:
    """Sonde de santé (sans authentification, sans information sensible)."""
    return Health(status="ok", version=__version__)


@router.get("/me")
def me(ctx: Ctx) -> Me:
    """Identité et attributions de l'utilisateur connecté."""
    return Me(
        username=ctx.username,
        display_name=ctx.display_name,
        roles=[RoleOut(role=b.role.value, perimeter_path=b.perimeter_path) for b in ctx.bindings],
    )
