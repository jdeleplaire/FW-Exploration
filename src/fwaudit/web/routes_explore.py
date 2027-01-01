"""Onglets Sécurité et Système d'une configuration, fiche d'un élément, filtres enregistrés.

Les pages sont complètes et utilisables sans JavaScript ; HTMX ne fait que remplacer le tableau par
celui de la nouvelle page. L'accès est vérifié par :class:`~fwaudit.imports.service.ImportService`
avant toute lecture de l'index.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import parse_qsl, urlencode

from fastapi import APIRouter, Form
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, Response
from pydantic import Field

from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db.models import ConfigImportRow, ElementRow
from fwaudit.editing.layers import RULE
from fwaudit.editing.service import WorkingCopyService
from fwaudit.explore import present
from fwaudit.explore.query import USAGE_MAX, Criteria, Explorer, Page
from fwaudit.explore.saved import SavedFilters
from fwaudit.explore.views import VIEWS, Tab, View, find_view, tab_views, view_of
from fwaudit.imports.service import ImportService
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect

router = APIRouter(prefix="/imports/{import_id}")
ElementIdPath = Annotated[str, PathParam(pattern=r"^[a-z_]{1,32}-[0-9a-f]{24}$")]


@dataclass(frozen=True, slots=True)
class TableRow:
    """Ligne prête à afficher.

    Attributes:
        row: élément.
        position: rang dans l'ordre d'évaluation, le cas échéant.
        cells: contenu de chaque colonne.
        remarks: mises en garde.
    """

    row: ElementRow
    position: int | None
    cells: list[list[present.Item]]
    remarks: list[str]


def view_url(import_id: int, view: View, params: dict[str, str] | None = None) -> str:
    """Adresse d'une vue (préfixe constant, identifiant entier, paramètres encodés)."""
    query = urlencode({"view": view.key, **(params or {})})
    return "/imports/" + str(int(import_id)) + "/" + view.tab.value + "?" + query


def ready(web: Web, ctx: AuthContext, import_id: int) -> ConfigImportRow:
    """Import visible et analysé.

    Raises:
        NotFoundError: import invisible.
        ValidationError: analyse non aboutie.
    """
    row = ImportService(web.db, web.state.clock, ctx).get(import_id)
    if row.status != "succeeded":
        raise ValidationError("Cette configuration n'est pas encore analysée, ou a été refusée.")
    return row


def _rows(view: View, page: Page) -> list[TableRow]:
    return [
        TableRow(
            row,
            page.positions.get(row.element_id),
            [present.cell(row, column, page.names) for column in view.columns],
            present.remarks(row.data),
        )
        for row in page.rows
    ]


@dataclass(frozen=True, slots=True)
class Target:
    """Ce que montre une page de tableau.

    Attributes:
        row: import consulté.
        view: vue.
        criteria: recherche, filtres et page.
    """

    row: ConfigImportRow
    view: View
    criteria: Criteria


def _table(web: Web, ctx: AuthContext, target: Target, *, error: str | None = None) -> Response:
    """Page d'une vue."""
    row, view, criteria = target.row, target.view, target.criteria
    explorer = Explorer(web.db, row.id)
    page = explorer.page(view, criteria)
    response = web.render(
        "explore/table.html",
        ctx=ctx,
        row=row,
        active=view.tab.value,
        view=view,
        views=tab_views(view.tab),
        counts=explorer.counts(criteria.search),
        indexed=explorer.indexed(),
        contexts=explorer.contexts(),
        criteria=criteria,
        page=page,
        rows=_rows(view, page),
        saved=SavedFilters(web.db, web.state.clock, ctx.user_id).for_view(view),
        url=lambda target, extra=None: view_url(row.id, target, extra),
        query=urlencode(criteria.params()),
        present=present,
        error=error,
        status_code=400 if error else 200,
    )
    response.headers["HX-Push-Url"] = view_url(row.id, view, criteria.params(page.page))
    return response


def _tab(web: Web, ctx: AuthContext, import_id: int, tab: Tab) -> Response:
    """Vue demandée d'un onglet, la première par défaut."""
    row = ready(web, ctx, import_id)
    key = web.request.query_params.get("view")
    view = tab_views(tab)[0] if key is None else find_view(tab, key)
    if view is None:
        raise NotFoundError("view")
    criteria = Criteria.parse(view, web.request.query_params)
    return _table(web, ctx, Target(row, view, criteria))


@router.get("/security", response_class=HTMLResponse)
def security(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Onglet Sécurité : règles, NAT, objets, groupes, services, listes d'URL, profils."""
    return _tab(web, ctx, import_id, Tab.SECURITY)


@router.get("/system", response_class=HTMLResponse)
def system(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Onglet Système, en lecture seule."""
    return _tab(web, ctx, import_id, Tab.SYSTEM)


@dataclass(frozen=True, slots=True)
class RuleEditor:
    """Ce que la fiche d'une règle propose.

    Attributes:
        refusal: raison pour laquelle la règle n'est pas modifiable.
        exemplars: nombre de contextes qui partagent la règle, dans une copie de travail.
    """

    refusal: str | None
    exemplars: int


def rule_editor(
    web: Web, ctx: AuthContext, config: ConfigImportRow, element: ElementRow
) -> RuleEditor | None:
    """Actions offertes sur une règle ; ``None`` pour un autre élément ou sans le droit."""
    service = WorkingCopyService(web.db, web.state.clock, ctx)
    if element.kind != RULE or not service.can_edit(config):
        return None
    refusal = service.refusal(config, element)
    shared = refusal is None and config.base_id is not None
    return RuleEditor(refusal, service.exemplars(config, element) if shared else 1)


@router.get("/elements/{element_id}", response_class=HTMLResponse)
def element(web: Web, ctx: Ctx, import_id: int, element_id: ElementIdPath) -> Response:
    """Fiche d'un élément : valeurs, origine, emplacement et usages."""
    config = ready(web, ctx, import_id)
    explorer = Explorer(web.db, config.id)
    found = explorer.element(element_id)
    if found is None:
        raise NotFoundError(f"element:{element_id}")
    data: dict[str, Any] = found.data
    usages, total = explorer.usages(element_id)
    view = view_of(found.kind, found.name)
    return web.render(
        "explore/element.html",
        ctx=ctx,
        row=config,
        active=view.tab.value,
        element=found,
        view=view,
        back=view_url(config.id, view),
        lines=present.details(data, explorer.names([data])),
        settings=present.settings(data),
        remarks=present.remarks(data),
        origin=present.origin_text(data["origin"]),
        source=data["source_ref"],
        editor=rule_editor(web, ctx, config, found),
        usages=[(u, view_of(u.row.kind, u.row.name)) for u in usages],
        usages_total=total,
        usages_max=USAGE_MAX,
    )


class FilterForm(CsrfForm):
    """Enregistrement du filtre affiché."""

    view: str = Field(max_length=32)
    name: str = Field(max_length=200)
    query: str = Field(default="", max_length=16_000)


@router.post("/filters")
def save_filter(
    web: Web, ctx: Ctx, import_id: int, form: Annotated[FilterForm, Form()]
) -> Response:
    """Enregistre le filtre affiché pour l'utilisateur."""
    check_csrf(web.token, form.csrf_token)
    row = ready(web, ctx, import_id)
    view = _view(form.view)
    criteria = Criteria.parse(view, dict(parse_qsl(form.query, max_num_fields=100)))
    try:
        SavedFilters(web.db, web.state.clock, ctx.user_id).save(view, form.name, criteria)
    except ValidationError as exc:
        web.db.rollback()
        return _table(web, ctx, Target(row, view, criteria), error=str(exc))
    web.db.commit()
    return redirect(view_url(row.id, view, criteria.params()))


@router.post("/filters/{filter_id}/delete")
def delete_filter(
    web: Web, ctx: Ctx, import_id: int, filter_id: int, form: Annotated[CsrfForm, Form()]
) -> Response:
    """Supprime un filtre de l'utilisateur."""
    check_csrf(web.token, form.csrf_token)
    row = ready(web, ctx, import_id)
    view = _view(SavedFilters(web.db, web.state.clock, ctx.user_id).delete(filter_id))
    web.db.commit()
    return redirect(view_url(row.id, view))


def _view(key: str) -> View:
    """Vue ``key``, quel que soit l'onglet.

    Raises:
        NotFoundError: vue inconnue.
    """
    for view in VIEWS:
        if view.key == key:
            return view
    raise NotFoundError("view")
