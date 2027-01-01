"""Copie de travail : modification des règles, différences, historique, commandes.

Les contrôles d'accès par projet sont faits par
:class:`~fwaudit.editing.service.WorkingCopyService`. Les pages fonctionnent sans JavaScript.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import ConfigDict, Field

from fwaudit.audit_runs.findings import score, weights
from fwaudit.audit_runs.service import AuditRunService
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db.models import ConfigImportRow, ElementRow
from fwaudit.editing import form as rule_form
from fwaudit.editing.service import (
    HISTORY_MAX,
    Change,
    Where,
    WorkingCopyService,
    layer_title,
)
from fwaudit.explore.present import mask
from fwaudit.explore.query import Explorer
from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import RuleType
from fwaudit.vendors.paloalto import ACTIONS
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_explore import ElementIdPath, ready
from fwaudit.web.routes_imports import download, import_url

router = APIRouter(prefix="/imports/{import_id}")
#: Taille d'une liste saisie.
TEXT_MAX = 100_000


def _service(web: Web, ctx: AuthContext) -> WorkingCopyService:
    return WorkingCopyService(web.db, web.state.clock, ctx)


def _changes_url(copy_id: int) -> str:
    return import_url(copy_id) + "/changes"


def _element_url(copy_id: int, element_id: str) -> str:
    return import_url(copy_id) + "/elements/" + element_id


# --- Copie ---------------------------------------------------------------------------------------


class CopyForm(CsrfForm):
    """Ouverture de la copie, éventuellement pour modifier une règle."""

    rule: str | None = Field(default=None, pattern=r"^rule-[0-9a-f]{24}$")


@router.post("/copy")
def open_copy(web: Web, ctx: Ctx, import_id: int, form: Annotated[CopyForm, Form()]) -> Response:
    """Ouvre la copie de travail d'une configuration, créée au besoin."""
    check_csrf(web.token, form.csrf_token)
    copy = _service(web, ctx).open(import_id)
    web.db.commit()
    if form.rule is not None and Explorer(web.db, copy.id).element(form.rule) is not None:
        return redirect(_element_url(copy.id, form.rule))
    return redirect(_changes_url(copy.id))


@dataclass(frozen=True, slots=True)
class CopyScore:
    """Score de la dernière analyse d'une configuration.

    Attributes:
        value: score, ``None`` sans analyse.
        stale: la copie a changé depuis.
    """

    value: int | None
    stale: bool


def _score(web: Web, ctx: AuthContext, row: ConfigImportRow) -> CopyScore:
    """Score de la dernière analyse aboutie."""
    service = AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)
    for run in service.list_for_import(row.id):
        if run.status == "succeeded" and run.controls is not None:
            found = score(run.controls, service.exceptions(run), weights(web.state.settings))
            return CopyScore(found.value, run.revision != row.revision)
    return CopyScore(None, stale=False)


def _shown(draft: RuleDraft | None, field: str) -> str:
    """Valeur d'un champ, une par ligne."""
    if draft is None:
        return ""
    value = getattr(draft, field)
    if isinstance(value, tuple):
        return "\n".join(mask(item) for item in value)
    if isinstance(value, bool):
        return "oui" if value else "non"
    return mask(str(value or ""))


def _fields(change: Change) -> list[tuple[str, str, str]]:
    """Champs à montrer : ceux qui changent, ou ceux d'une règle créée ou supprimée."""
    whole = change.kind in {"created", "deleted"}
    fields = RuleDraft.model_fields if whole else change.fields
    found = [(f, _shown(change.before, f), _shown(change.after, f)) for f in fields]
    return [row for row in found if not whole or not {row[1], row[2]} <= {"", "non"}]


@router.get("/changes", response_class=HTMLResponse)
def changes(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Onglet Modifications : différences, scores, commandes et historique."""
    row = ready(web, ctx, import_id)
    service = _service(web, ctx)
    common: dict[str, Any] = {
        "ctx": ctx,
        "row": row,
        "active": "changes",
        "can_edit": service.can_edit(row),
    }
    if row.base_id is None:
        return web.render("editing/none.html", **common, copy=service.of(row))
    return _changes_page(web, service, row, common)


def _changes_page(
    web: Web,
    service: WorkingCopyService,
    row: ConfigImportRow,
    common: dict[str, Any],
    error: str | None = None,
) -> Response:
    base = web.db.get(ConfigImportRow, row.base_id)
    if base is None:  # pragma: no cover - la copie est supprimée avec son original
        raise NotFoundError("base")
    ctx: AuthContext = common["ctx"]
    return web.render(
        "editing/changes.html",
        **common,
        layers=[(layer_title(d), [(c, _fields(c)) for c in d.changes]) for d in service.diff(row)],
        history=service.history(row),
        history_max=HISTORY_MAX,
        scores=(_score(web, ctx, base), _score(web, ctx, row)),
        can_export=ctx.can(Permission.CONFIG_EXPORT, row.project_id),
        can_delete=ctx.can(Permission.CONFIG_DELETE, row.project_id),
        mask=mask,
        error=error,
        status_code=400 if error else 200,
    )


class RevisionForm(CsrfForm):
    """Écriture sur une copie, dans l'état que l'utilisateur a sous les yeux."""

    revision: int = Field(ge=0)


@router.post("/undo")
def undo(web: Web, ctx: Ctx, import_id: int, form: Annotated[RevisionForm, Form()]) -> Response:
    """Annule la dernière modification."""
    check_csrf(web.token, form.csrf_token)
    service = _service(web, ctx)
    try:
        service.undo(import_id, form.revision)
    except ValidationError as exc:
        web.db.rollback()
        row = service.copy(import_id)
        common = {"ctx": ctx, "row": row, "active": "changes", "can_edit": True}
        return _changes_page(web, service, row, common, str(exc))
    web.db.commit()
    return redirect(_changes_url(import_id))


# --- Règles --------------------------------------------------------------------------------------


class RuleForm(RevisionForm):
    """Contenu d'une règle ; une liste s'écrit une valeur par ligne."""

    model_config = ConfigDict(str_max_length=TEXT_MAX)

    where: Literal["before", "after"] = "after"
    name: str = ""
    action: str = ""
    rule_type: str = RuleType.UNIVERSAL.value
    enabled: bool = False
    negate_source: bool = False
    negate_destination: bool = False
    log_start: bool = False
    log_end: bool = False
    source_zones: str = ""
    destination_zones: str = ""
    sources: str = ""
    destinations: str = ""
    users: str = ""
    applications: str = ""
    services: str = ""
    url_categories: str = ""
    source_hip: str = ""
    destination_hip: str = ""
    profiles: str = ""
    tags: str = ""
    log_profile: str = ""
    schedule: str = ""
    comment: str = ""


@dataclass(frozen=True, slots=True)
class RuleTarget:
    """Règle affichée par un formulaire.

    Attributes:
        copy: copie de travail.
        element: règle modifiée, ou voisine de la règle à créer.
        draft: contenu de départ.
        creating: le formulaire crée une règle.
    """

    copy: ConfigImportRow
    element: ElementRow
    draft: RuleDraft
    creating: bool


def _target(
    web: Web, ctx: AuthContext, import_id: int, element_id: str, *, creating: bool
) -> RuleTarget:
    """Règle modifiable d'une copie.

    Raises:
        NotFoundError: copie ou règle invisible.
        PermissionDeniedError: modification non autorisée.
        ValidationError: règle non modifiable.
    """
    service = _service(web, ctx)
    copy = service.copy(import_id, Permission.CONFIG_EDIT)
    element = Explorer(web.db, copy.id).element(element_id)
    if element is None:
        raise NotFoundError(f"rule:{element_id}")
    reason = service.refusal(copy, element)
    if reason is not None:
        raise ValidationError(reason)
    draft = rule_form.NEW_RULE if creating else service.draft(copy, element)
    return RuleTarget(copy, element, draft, creating)


def _form_page(
    web: Web, ctx: AuthContext, target: RuleTarget, sent: RuleForm | None, error: str | None
) -> Response:
    """Formulaire d'une règle ; une saisie refusée est réaffichée."""
    values = rule_form.values(target.draft) if sent is None else sent.model_dump()
    return web.render(
        "editing/rule.html",
        ctx=ctx,
        row=target.copy,
        active="security",
        element=target.element,
        creating=target.creating,
        where=sent.where if sent else "after",
        values=values,
        exemplars=_service(web, ctx).exemplars(target.copy, target.element),
        actions=list(ACTIONS),
        rule_types=[t.value for t in RuleType],
        back=_element_url(target.copy.id, target.element.element_id),
        error=error,
        status_code=400 if error else 200,
    )


@router.get("/elements/{element_id}/edit", response_class=HTMLResponse)
def edit_page(web: Web, ctx: Ctx, import_id: int, element_id: ElementIdPath) -> Response:
    """Formulaire de modification d'une règle."""
    target = _target(web, ctx, import_id, element_id, creating=False)
    return _form_page(web, ctx, target, None, None)


@router.post("/elements/{element_id}/edit")
def edit(
    web: Web,
    ctx: Ctx,
    import_id: int,
    element_id: ElementIdPath,
    form: Annotated[RuleForm, Form()],
) -> Response:
    """Enregistre le contenu d'une règle dans la copie."""
    check_csrf(web.token, form.csrf_token)
    target = _target(web, ctx, import_id, element_id, creating=False)
    try:
        draft = rule_form.read(form.model_dump(), target.draft)
        _service(web, ctx).update(import_id, element_id, draft, form.revision)
    except ValidationError as exc:
        web.db.rollback()
        target = _target(web, ctx, import_id, element_id, creating=False)
        return _form_page(web, ctx, target, form, str(exc))
    web.db.commit()
    return redirect(_element_url(import_id, element_id))


@router.get("/elements/{element_id}/new", response_class=HTMLResponse)
def new_page(web: Web, ctx: Ctx, import_id: int, element_id: ElementIdPath) -> Response:
    """Formulaire de création d'une règle, à côté d'une autre."""
    target = _target(web, ctx, import_id, element_id, creating=True)
    return _form_page(web, ctx, target, None, None)


@router.post("/elements/{element_id}/new")
def new(
    web: Web,
    ctx: Ctx,
    import_id: int,
    element_id: ElementIdPath,
    form: Annotated[RuleForm, Form()],
) -> Response:
    """Crée une règle dans la copie."""
    check_csrf(web.token, form.csrf_token)
    target = _target(web, ctx, import_id, element_id, creating=True)
    try:
        draft = rule_form.read(form.model_dump(), target.draft)
        created = _service(web, ctx).create(
            import_id, element_id, Where(form.where), draft, form.revision
        )
    except ValidationError as exc:
        web.db.rollback()
        target = _target(web, ctx, import_id, element_id, creating=True)
        return _form_page(web, ctx, target, form, str(exc))
    web.db.commit()
    return redirect(_element_url(import_id, created))


class ActionForm(RevisionForm):
    """Opération sur une règle entière."""

    action: Literal["enable", "disable", "delete", "move"]
    where: Where = Where.AFTER
    target: str = ""


@router.post("/elements/{element_id}/action")
def act(
    web: Web,
    ctx: Ctx,
    import_id: int,
    element_id: ElementIdPath,
    form: Annotated[ActionForm, Form()],
) -> Response:
    """Active, désactive, supprime ou déplace une règle."""
    check_csrf(web.token, form.csrf_token)
    service = _service(web, ctx)
    target = _target(web, ctx, import_id, element_id, creating=False)
    url = _element_url(import_id, element_id)
    if form.action == "delete":
        service.delete(import_id, element_id, form.revision)
        url = _changes_url(import_id)
    elif form.action == "move":
        service.move(import_id, element_id, form.where, form.target.strip(), form.revision)
    else:
        draft = target.draft.model_copy(update={"enabled": form.action == "enable"})
        service.update(import_id, element_id, draft, form.revision)
    web.db.commit()
    return redirect(url)


# --- Commandes -----------------------------------------------------------------------------------


@router.get("/commands", response_class=HTMLResponse)
def commands(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Commandes d'application et de retour arrière, à relire."""
    service = _service(web, ctx)
    row = service.copy(import_id, Permission.CONFIG_EXPORT)
    return web.render(
        "editing/commands.html",
        ctx=ctx,
        row=row,
        active="changes",
        sides=[
            ("apply", service.commands(import_id)),
            ("rollback", service.commands(import_id, rollback=True)),
        ],
    )


@router.get("/commands/file")
def commands_file(
    web: Web, ctx: Ctx, import_id: int, side: Annotated[Literal["apply", "rollback"], Query()]
) -> Response:
    """Téléchargement d'un fichier de commandes."""
    text = _service(web, ctx).export_commands(import_id, rollback=side == "rollback")
    web.db.commit()
    name = "application" if side == "apply" else "retour-arriere"
    return download(text, f"copie-{int(import_id)}-{name}.txt", "text/plain; charset=utf-8")
