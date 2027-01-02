"""Traitement des constats : liste, preuve, correction de la règle et suivi sur un seul écran.

Une même page sert à lire un constat, modifier la règle en cause dans la copie de travail et
enregistrer le suivi, puis passe au constat suivant de la liste filtrée. Elle est complète et
utilisable sans JavaScript ; HTMX ne remplace que le constat affiché et la liste.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import date
from typing import Annotated, Any, Final, Literal
from urllib.parse import parse_qsl, urlencode

from fastapi import APIRouter, Form
from fastapi.responses import HTMLResponse, Response
from pydantic import BeforeValidator, Field

from fwaudit.audit.catalog import LABELS
from fwaudit.audit.levels import level_name
from fwaudit.audit.result import Control, Status
from fwaudit.audit.rules import Subject
from fwaudit.audit_runs.findings import (
    FindingCriteria,
    TrackedFinding,
    Tracking,
    finding_level,
    fixable,
    scope_key,
    weights,
)
from fwaudit.audit_runs.service import AuditRunService, TrackingEntry
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import AuditRunRow, ConfigImportRow, ElementRow
from fwaudit.editing import form as rule_form
from fwaudit.editing.layers import RULE
from fwaudit.editing.service import STALE, Where, WorkingCopyService
from fwaudit.explore.query import Explorer
from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import RuleType
from fwaudit.vendors.paloalto import ACTIONS
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_editing import RuleForm

router = APIRouter(prefix="/audits/{audit_id}/findings/{finding_id}")
#: Longueur d'un commentaire, retours à la ligne comptés double par le navigateur.
TEXT_MAX = 4000
FILTER_MAX = 2000
#: Champs d'une règle à revoir selon les faits cités en preuve.
_FIELDS: Final[Mapping[str, tuple[str, ...]]] = {
    "source_is_any": ("sources",),
    "destination_is_any": ("destinations",),
    "service_is_any": ("services",),
    "services": ("services",),
    "application_is_any": ("applications",),
    "applications": ("applications",),
    "logged": ("log_end",),
    "log_at_end": ("log_end",),
    "has_comment": ("comment",),
    "has_schedule": ("schedule",),
    "has_profiles": ("profiles",),
}


class ListForm(CsrfForm):
    """Écriture depuis un constat ; ``filter`` rappelle la liste affichée."""

    filter: str = Field(default="", max_length=FILTER_MAX)

    def criteria(self) -> FindingCriteria:
        """Filtres de la liste affichée."""
        return FindingCriteria.parse(dict(parse_qsl(self.filter, max_num_fields=20)))


class TreatmentForm(RuleForm, ListForm):
    """Traitement d'un constat : règle corrigée, le cas échéant, et suivi."""

    revision: int = Field(default=0, ge=0)
    #: Le formulaire portait les champs de la règle.
    edited: bool = False
    move: Literal["", "before", "after", "top", "bottom"] = ""
    target: str = ""
    status: Tracking
    note: str = Field(default="", max_length=TEXT_MAX)
    justification: str = Field(default="", max_length=TEXT_MAX)
    until: Annotated[date | None, BeforeValidator(lambda value: value or None)] = None
    then: Literal["stay", "next", "delete"] = "stay"

    def entry(self) -> TrackingEntry:
        """Suivi saisi."""
        return TrackingEntry(self.status, self.note, self.justification, self.until)


class FixForm(ListForm):
    """Application d'un correctif : au constat, ou à tous ceux du contrôle."""

    scope: Literal["one", "all"] = "one"


# --- Adresses ------------------------------------------------------------------------------------


def _url(audit_id: int, finding_id: int, params: Mapping[str, str]) -> str:
    """Adresse d'un constat dans une liste (préfixe constant, identifiants entiers)."""
    path = "/audits/" + str(int(audit_id)) + "/findings/" + str(int(finding_id))
    return path + ("?" + urlencode(params) if params else "")


def _after(
    svc: AuditRunService, run: AuditRunRow, item: TrackedFinding, form: ListForm, *, go_on: bool
) -> Response:
    """Passe au constat suivant de la liste, ou revient sur celui-ci."""
    criteria = form.criteria()
    following = svc.findings(run).around(criteria, item.row).next if go_on else None
    params = {**criteria.params(), "saved": str(item.row.id)}
    return redirect(_url(run.id, following or item.row.id, params))


# --- Règle en cause ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Correction:
    """Règle à corriger, telle que la copie de travail la connaît.

    Attributes:
        copy: copie de travail, si elle existe déjà.
        draft: contenu actuel de la règle, ``None`` si elle n'est pas modifiable ici.
        refusal: raison pour laquelle elle ne l'est pas.
        exemplars: nombre de contextes qui partagent la règle.
    """

    copy: ConfigImportRow | None
    draft: RuleDraft | None
    refusal: str | None = None
    exemplars: int = 1


def _correction(
    web: Web, ctx: AuthContext, run: AuditRunRow, item: TrackedFinding
) -> Correction | None:
    """Correction possible depuis un constat ; ``None`` sans le droit de modifier."""
    copies = WorkingCopyService(web.db, web.state.clock, ctx)
    config = run.config_import
    if not copies.can_edit(config):
        return None
    copy = config if config.base_id is not None else copies.of(config)
    source = copy or config
    element = Explorer(web.db, source.id).element(item.row.element_id)
    if element is None and item.linked:
        return Correction(copy, None, "Règle supprimée dans la copie de travail.")
    if element is None or element.kind != RULE:
        return Correction(
            copy,
            None,
            "Seules les règles de sécurité sont modifiables dans l'application : corriger cet "
            "élément sur l'équipement ou sur Panorama, puis enregistrer le suivi.",
        )
    return _rule(copies, source, copy, element)


def _rule(
    copies: WorkingCopyService,
    source: ConfigImportRow,
    copy: ConfigImportRow | None,
    element: ElementRow,
) -> Correction:
    refusal = copies.refusal(source, element)
    if refusal is not None:
        return Correction(copy, None, refusal)
    shared = copies.exemplars(copy, element) if copy is not None else 1
    return Correction(copy, copies.draft(source, element), exemplars=shared)


def _concerned(item: TrackedFinding) -> set[str]:
    """Champs de la règle que la preuve met en cause."""
    cited = {fact["label"] for fact in item.row.detail["evidence"]}
    labels = LABELS[Subject.SECURITY_RULE]
    return {field for fact, fields in _FIELDS.items() if labels[fact] in cited for field in fields}


# --- Page ----------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Sent:
    """Saisie refusée, à réafficher.

    Attributes:
        criteria: filtres de la liste.
        error: motif du refus.
        form: saisie.
    """

    criteria: FindingCriteria
    error: str
    form: TreatmentForm | None = None


def _entry(item: TrackedFinding) -> TrackingEntry:
    """Suivi enregistré d'un constat, ou valeurs initiales du formulaire."""
    row = item.entry
    if row is None:
        return TrackingEntry(Tracking.TODO)
    return TrackingEntry(item.tracking, row.comment, row.justification, row.exception_until)


def _listed(
    web: Web, svc: AuditRunService, target: tuple[AuditRunRow, TrackedFinding], sent: Sent | None
) -> dict[str, Any]:
    """Liste filtrée autour du constat affiché."""
    run, item = target
    asked = web.request.query_params if sent is None else {}
    criteria = FindingCriteria.parse(asked) if sent is None else sent.criteria
    store = svc.findings(run)
    around = store.around(criteria, item.row)
    if "page" not in asked:
        criteria = replace(criteria, page=around.page)
    params = criteria.params()
    here = item.row.id
    saved = asked.get("saved", "")
    done = store.get(int(saved)) if saved.isascii() and saved.isdecimal() else None
    return {
        "criteria": criteria,
        "page": store.page(criteria),
        "around": around,
        "filter": urlencode(params),
        "saved": done,
        "url": lambda finding_id: _url(run.id, finding_id, params),
        "leaf": lambda page: _url(run.id, here, {**params, "page": str(page)}),
    }


def _control(svc: AuditRunService, run: AuditRunRow, item: TrackedFinding) -> Control:
    return {c.rule_id: c for c in svc.overview(run).controls}[item.row.rule_id]


def _has_fix(control: Control, item: TrackedFinding) -> bool:
    """Vrai si le correctif du contrôle s'applique à ce constat."""
    return (
        control.fix is not None
        and item.row.status == Status.NON_COMPLIANT.value
        and not item.row.detail.get("partial")
    )


def _finding_page(
    web: Web,
    ctx: AuthContext,
    target: tuple[AuditRunRow, TrackedFinding],
    sent: Sent | None = None,
) -> Response:
    """Constat affiché à côté de la liste ; une saisie refusée est réaffichée."""
    run, item = target
    svc = AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)
    overview = svc.overview(run)
    control = _control(svc, run, item)
    concerned = set(item.row.affected)
    correction = _correction(web, ctx, run, item)
    draft = correction.draft if correction is not None else None
    form = sent.form if sent is not None else None
    values = form.model_dump() if form is not None else rule_form.values(draft) if draft else {}
    response = web.render(
        "audits/finding.html",
        ctx=ctx,
        row=run.config_import,
        active="analysis",
        run=run,
        item=item,
        finding=item.row,
        overview=overview,
        levels=svc.levels(run, weights(web.state.settings)),
        scope_key=scope_key,
        finding_level=finding_level,
        definer=finding_level(item.row),
        level_name=level_name,
        affected=[
            (f.name, [c.name for c in f.contexts if c.id in concerned])
            for f in overview.firewalls
            if any(c.id in concerned for c in f.contexts)
        ],
        control=control,
        entry=form.entry() if form is not None else _entry(item),
        can_track=svc.can_run(run.config_import),
        can_fix=_has_fix(control, item) and draft is not None,
        correction=correction,
        values=values,
        concerned=_concerned(item) if draft is not None else (),
        actions=list(ACTIONS),
        rule_types=[t.value for t in RuleType],
        related=svc.findings(run).same_element(item.row),
        failure=sent.error if sent is not None else None,
        status_code=200 if sent is None else 400,
        **_listed(web, svc, target, sent),
    )
    # L'adresse affichée ne garde pas l'accusé d'enregistrement ; un refus ne la change pas.
    query = {k: v for k, v in web.request.query_params.items() if k != "saved"}
    shown = _url(run.id, item.row.id, query) if sent is None else "false"
    again = web.request.query_params.get("saved") == str(item.row.id)
    response.headers["HX-Replace-Url" if again else "HX-Push-Url"] = shown
    return response


def _service(web: Web, ctx: AuthContext) -> AuditRunService:
    return AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)


@router.get("", response_class=HTMLResponse)
def finding(web: Web, ctx: Ctx, audit_id: int, finding_id: int) -> Response:
    """Constat et liste : preuve, recommandation, correction et suivi."""
    return _finding_page(web, ctx, _service(web, ctx).finding(audit_id, finding_id))


@router.post("")
def treat_finding(
    web: Web,
    ctx: Ctx,
    audit_id: int,
    finding_id: int,
    form: Annotated[TreatmentForm, Form()],
) -> Response:
    """Enregistre en une fois la règle corrigée, dans la copie, et le suivi du constat."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    svc.get(audit_id, Permission.AUDIT_RUN)
    run, item = svc.finding(audit_id, finding_id)
    try:
        corrected = form.edited and _correct(web, ctx, (run, item), form)
        entry = form.entry()
        if corrected and entry.status is Tracking.TODO:
            entry = replace(entry, status=Tracking.FIXED)
        svc.track(audit_id, finding_id, entry)
    except ValidationError as exc:
        web.db.rollback()
        sent = Sent(form.criteria(), str(exc), form)
        return _finding_page(web, ctx, svc.finding(audit_id, finding_id), sent)
    web.db.commit()
    return _after(svc, run, item, form, go_on=form.then != "stay")


def _correct(
    web: Web, ctx: AuthContext, target: tuple[AuditRunRow, TrackedFinding], form: TreatmentForm
) -> bool:
    """Reporte la saisie dans la copie, créée au besoin ; faux si la règle ne change pas.

    Raises:
        PermissionDeniedError: modification non autorisée.
        ValidationError: saisie refusée, ou copie modifiée entre-temps.
    """
    run, item = target
    ctx.require(Permission.CONFIG_EDIT, run.config_import.project_id)
    correction = _correction(web, ctx, run, item)
    if correction is None or correction.draft is None:
        raise ValidationError(STALE)
    draft = rule_form.read(form.model_dump(), correction.draft)
    changed = bool(correction.draft.differences(draft))
    if not changed and not form.move and form.then != "delete":
        return False
    copies = WorkingCopyService(web.db, web.state.clock, ctx)
    copy, element_id = copies.open(run.import_id), item.row.element_id
    if form.then == "delete":
        copies.delete(copy.id, element_id, form.revision)
        return True
    if changed:
        copies.update(copy.id, element_id, draft, form.revision)
    if form.move:
        revision = copy.revision if changed else form.revision
        copies.move(copy.id, element_id, Where(form.move), form.target.strip(), revision)
    return True


@router.post("/fix")
def fix_finding(
    web: Web, ctx: Ctx, audit_id: int, finding_id: int, form: Annotated[FixForm, Form()]
) -> Response:
    """Applique le correctif du contrôle dans la copie, créée au besoin, et note le suivi."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    svc.get(audit_id, Permission.CONFIG_EDIT)
    run, item = svc.finding(audit_id, finding_id)
    copies = WorkingCopyService(web.db, web.state.clock, ctx)
    control = _control(svc, run, item)
    try:
        if control.fix is None or not _has_fix(control, item):
            raise ValidationError("Aucun correctif automatique pour ce constat.")
        copy = copies.open(run.import_id)
        targets = (
            [item.row.element_id]
            if form.scope == "one"
            else fixable(web.db, run, item.row.rule_id, web.state.clock.now().date())
        )
        done = copies.fix(copy.id, targets, control.fix, item.row.rule_id)
        svc.mark_fixed(audit_id, item.row.rule_id, done)
    except ValidationError as exc:
        web.db.rollback()
        sent = Sent(form.criteria(), str(exc))
        return _finding_page(web, ctx, svc.finding(audit_id, finding_id), sent)
    web.db.commit()
    return _after(svc, run, item, form, go_on=True)
