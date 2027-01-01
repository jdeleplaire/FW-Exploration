"""Accueil (une carte par projet) et page d'un projet."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import Field
from sqlalchemy import func, select

from fwaudit.audit_runs.findings import latest_scores, weights
from fwaudit.auth.admin import AdminService
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import ConfigImportRow, Project
from fwaudit.imports.service import visible
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_imports import list_page

router = APIRouter()
TECHNOLOGIES = {"paloalto": "Palo Alto"}


class Sort(StrEnum):
    """Ordres de tri des projets."""

    NAME = "nom"
    RECENT = "recent"
    SCORE = "score"


class ProjectForm(CsrfForm):
    """Création d'un projet."""

    name: str = Field(max_length=128)


@dataclass(frozen=True, slots=True)
class Card:
    """Carte d'un projet.

    Attributes:
        project: Projet.
        technology: Nom affiché de la technologie.
        imports: Nombre de configurations importées.
        last_import: Date du dernier import, ``None`` s'il n'y en a pas.
        score: Score de la dernière configuration, ``None`` si elle n'a pas été analysée.
    """

    project: Project
    technology: str
    imports: int
    last_import: datetime | None
    score: int | None


def _cards(web: Web, ctx: AuthContext, query: str, sort: Sort) -> list[Card]:
    """Cartes des projets visibles dont le nom contient ``query``."""
    db = web.db
    stmt = (
        select(ConfigImportRow.project_id, func.count(), func.max(ConfigImportRow.created_at))
        .where(ConfigImportRow.base_id.is_(None))
        .group_by(ConfigImportRow.project_id)
    )
    stats = {project_id: (count, last) for project_id, count, last in db.execute(stmt)}
    wanted = query.strip().casefold()
    projects = [p for p in visible(db, ctx, Permission.CONFIG_VIEW) if wanted in p.name_key]
    scores = latest_scores(
        db, [p.id for p in projects], web.state.clock.now().date(), weights(web.state.settings)
    )
    cards = [
        Card(
            p,
            TECHNOLOGIES.get(p.technology, p.technology),
            imports=stats.get(p.id, (0, None))[0],
            last_import=stats.get(p.id, (0, None))[1],
            score=scores.get(p.id),
        )
        for p in projects
    ]
    if sort is Sort.RECENT:
        cards.sort(key=lambda c: c.last_import or c.project.created_at, reverse=True)
    if sort is Sort.SCORE:  # le plus faible d'abord, les projets sans score à la fin
        cards.sort(key=lambda c: (c.score is None, c.score or 0))
    return cards


def _home(
    web: Web,
    ctx: AuthContext,
    query: str = "",
    sort: Sort = Sort.NAME,
    *,
    error: str | None = None,
) -> Response:
    return web.render(
        "home.html",
        ctx=ctx,
        cards=_cards(web, ctx, query, sort),
        query=query,
        sort=sort.value,
        sorts=[s.value for s in Sort],
        can_create=ctx.can(Permission.MANAGE_PROJECTS),
        error=error,
        status_code=400 if error else 200,
    )


@router.get("/", response_class=HTMLResponse)
def home(
    web: Web,
    ctx: Ctx,
    q: Annotated[str, Query(max_length=128)] = "",
    tri: Sort = Sort.NAME,
) -> Response:
    """Accueil : cartes des projets de l'utilisateur, recherche et tri."""
    return _home(web, ctx, q, tri)


@router.post("/projects")
def create_project(web: Web, ctx: Ctx, form: Annotated[ProjectForm, Form()]) -> Response:
    """Crée un projet (administrateur)."""
    check_csrf(web.token, form.csrf_token)
    try:
        project = AdminService(web.db, web.state.clock, ctx).create_project(form.name)
    except ValidationError as exc:
        web.db.rollback()
        return _home(web, ctx, error=str(exc))
    web.db.commit()
    return redirect("/projects/" + str(int(project.id)))


@router.get("/projects/{project_id}", response_class=HTMLResponse)
def project_detail(
    web: Web, ctx: Ctx, project_id: int, page: Annotated[int, Query(ge=1, le=100_000)] = 1
) -> Response:
    """Page d'un projet : configurations importées et dépôt."""
    return list_page(web, ctx, project_id, page)
