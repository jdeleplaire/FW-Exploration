"""Onglet Analyse : lancement, score, constats et leur suivi, rapports téléchargeables.

L'évaluation a lieu dans le worker ; les contrôles d'accès par projet sont faits par
:class:`~fwaudit.audit_runs.service.AuditRunService`. Les pages sont utilisables sans JavaScript ;
HTMX ne fait que remplacer la liste des constats.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BeforeValidator, ConfigDict, Field, StringConstraints

from fwaudit.audit.levels import level_name
from fwaudit.audit.result import Status
from fwaudit.audit_runs.findings import (
    FindingCriteria,
    TrackedFinding,
    Tracking,
    control_exceptions,
    finding_level,
    fixable,
    scope_key,
    score,
    weights,
)
from fwaudit.audit_runs.service import AuditRunService, TrackingEntry, available_packs
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import AuditRunRow, ConfigImportRow, JobRow
from fwaudit.editing.service import WorkingCopyService
from fwaudit.imports.service import ImportService
from fwaudit.reports.formats import ReportFormat, render_report
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_imports import download

router = APIRouter()
#: Longueur d'un commentaire, retours à la ligne comptés double par le navigateur.
TEXT_MAX = 4000


def audit_url(audit_id: int) -> str:
    """Chemin de la page d'une analyse (préfixe constant, identifiant entier)."""
    return "/audits/" + str(int(audit_id))


def _service(web: Web, ctx: AuthContext) -> AuditRunService:
    return AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)


class AuditForm(CsrfForm):
    """Formulaire de lancement d'une analyse : packs cochés."""

    packs: list[Annotated[str, StringConstraints(max_length=32)]] = Field(
        default_factory=list, max_length=20
    )


class TrackingForm(CsrfForm):
    """Suivi d'un constat."""

    model_config = ConfigDict(str_max_length=TEXT_MAX)

    status: Tracking
    comment: str = ""
    justification: str = ""
    until: Annotated[date | None, BeforeValidator(lambda value: value or None)] = None


def _job_state(web: Web, row: AuditRunRow) -> str | None:
    job = web.db.get(JobRow, row.job_id) if row.job_id else None
    return job.state if job else None


def _outcome(web: Web, svc: AuditRunService, run: AuditRunRow) -> dict[str, Any]:
    """Score, contrôles et page de constats d'une analyse terminée."""
    overview = svc.overview(run)
    exceptions = svc.exceptions(run)
    weighting = weights(web.state.settings)
    criteria = FindingCriteria.parse(web.request.query_params)
    return {
        "overview": overview,
        "score": score(run.controls or {"items": []}, exceptions, weighting),
        "levels": svc.levels(run, weighting),
        "scope_key": scope_key,
        "finding_level": finding_level,
        "level_name": level_name,
        "weights": weighting,
        "covered": control_exceptions(overview.controls, exceptions),
        "criteria": criteria,
        "page": svc.findings(run).page(criteria),
        "url": lambda params: audit_url(run.id) + "?" + urlencode(params),
    }


def _page(
    web: Web,
    ctx: AuthContext,
    row: ConfigImportRow,
    run: AuditRunRow | None,
    error: str | None = None,
) -> Response:
    """Onglet Analyse d'une configuration, sur l'analyse ``run``."""
    svc = _service(web, ctx)
    can_run = row.status == "succeeded" and svc.can_run(row)
    outdated = run is not None and svc.outdated(run)
    finished = run is not None and run.status == "succeeded" and not outdated
    return web.render(
        "audits/detail.html",
        ctx=ctx,
        row=row,
        active="analysis",
        run=run,
        runs=svc.list_for_import(row.id),
        outdated=outdated,
        job_state=_job_state(web, run) if run else None,
        can_run=can_run,
        packs=available_packs(web.state.settings.rules_dir) if can_run else [],
        formats=list(ReportFormat),
        can_export=ctx.can(Permission.REPORT_EXPORT, row.project_id),
        error=error,
        status_code=400 if error else 200,
        **(_outcome(web, svc, run) if run is not None and finished else {}),
    )


def _latest(web: Web, ctx: AuthContext, import_id: int, error: str | None = None) -> Response:
    """Onglet Analyse sur la dernière analyse d'une configuration.

    Raises:
        NotFoundError: import invisible.
    """
    row = ImportService(web.db, web.state.clock, ctx).get(import_id)
    runs = _service(web, ctx).list_for_import(row.id)
    return _page(web, ctx, row, runs[0] if runs else None, error)


@router.get("/imports/{import_id}/analysis", response_class=HTMLResponse)
def analysis(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Onglet Analyse : dernière analyse de la configuration, ou formulaire de lancement."""
    return _latest(web, ctx, import_id)


@router.post("/imports/{import_id}/audits")
def run_audit(web: Web, ctx: Ctx, import_id: int, form: Annotated[AuditForm, Form()]) -> Response:
    """Lance l'analyse d'un import par les packs cochés."""
    check_csrf(web.token, form.csrf_token)
    try:
        row = _service(web, ctx).create(import_id, form.packs)
    except ValidationError as exc:
        web.db.rollback()
        return _latest(web, ctx, import_id, str(exc))
    web.db.commit()
    return redirect(audit_url(row.id))


@router.get("/audits/{audit_id}", response_class=HTMLResponse)
def audit_detail(web: Web, ctx: Ctx, audit_id: int) -> Response:
    """Onglet Analyse sur une analyse donnée, avec filtres et pagination."""
    run = _service(web, ctx).get(audit_id)
    return _page(web, ctx, run.config_import, run)


def _entry(item: TrackedFinding) -> TrackingEntry:
    """Suivi enregistré d'un constat, ou valeurs initiales du formulaire."""
    row = item.entry
    if row is None:
        return TrackingEntry(Tracking.TODO)
    return TrackingEntry(item.tracking, row.comment, row.justification, row.exception_until)


def _finding_page(
    web: Web,
    ctx: AuthContext,
    target: tuple[AuditRunRow, TrackedFinding],
    entry: TrackingEntry | None = None,
    error: str | None = None,
) -> Response:
    """Fiche d'un constat ; ``entry`` réaffiche une saisie refusée."""
    run, item = target
    svc = _service(web, ctx)
    overview = svc.overview(run)
    controls = {c.rule_id: c for c in overview.controls}
    concerned = set(item.row.affected)
    return web.render(
        "audits/finding.html",
        ctx=ctx,
        row=run.config_import,
        active="analysis",
        run=run,
        item=item,
        finding=item.row,
        definer=finding_level(item.row),
        level_name=level_name,
        affected=[
            (f.name, [c.name for c in f.contexts if c.id in concerned])
            for f in overview.firewalls
            if any(c.id in concerned for c in f.contexts)
        ],
        control=controls[item.row.rule_id],
        entry=entry or _entry(item),
        can_track=svc.can_run(run.config_import),
        can_fix=controls[item.row.rule_id].fix is not None
        and item.row.status == Status.NON_COMPLIANT.value
        and not item.row.detail.get("partial")
        and ctx.can(Permission.CONFIG_EDIT, run.config_import.project_id),
        error=error,
        status_code=400 if error else 200,
    )


@router.get("/audits/{audit_id}/findings/{finding_id}", response_class=HTMLResponse)
def finding(web: Web, ctx: Ctx, audit_id: int, finding_id: int) -> Response:
    """Fiche d'un constat : preuve, recommandation, référence et suivi."""
    return _finding_page(web, ctx, _service(web, ctx).finding(audit_id, finding_id))


@router.post("/audits/{audit_id}/findings/{finding_id}")
def track_finding(
    web: Web,
    ctx: Ctx,
    audit_id: int,
    finding_id: int,
    form: Annotated[TrackingForm, Form()],
) -> Response:
    """Enregistre le suivi d'un constat."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    entry = TrackingEntry(form.status, form.comment, form.justification, form.until)
    try:
        svc.track(audit_id, finding_id, entry)
    except ValidationError as exc:
        web.db.rollback()
        return _finding_page(web, ctx, svc.finding(audit_id, finding_id), entry, str(exc))
    web.db.commit()
    return redirect(audit_url(audit_id) + "/findings/" + str(int(finding_id)))


class FixForm(CsrfForm):
    """Application d'un correctif : au constat, ou à tous ceux du contrôle."""

    scope: Literal["one", "all"] = "one"


@router.post("/audits/{audit_id}/findings/{finding_id}/fix")
def fix_finding(
    web: Web, ctx: Ctx, audit_id: int, finding_id: int, form: Annotated[FixForm, Form()]
) -> Response:
    """Applique le correctif du contrôle sur la copie de travail, créée au besoin."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    svc.get(audit_id, Permission.CONFIG_EDIT)
    run, item = svc.finding(audit_id, finding_id)
    copies = WorkingCopyService(web.db, web.state.clock, ctx)
    fix = {c.rule_id: c.fix for c in svc.overview(run).controls}[item.row.rule_id]
    try:
        partial = item.row.detail.get("partial")
        if fix is None or partial or item.row.status != Status.NON_COMPLIANT.value:
            raise ValidationError("Aucun correctif automatique pour ce constat.")
        copy = copies.open(run.import_id)
        targets = (
            [item.row.element_id]
            if form.scope == "one"
            else fixable(web.db, run, item.row.rule_id, web.state.clock.now().date())
        )
        copies.fix(copy.id, targets, fix, item.row.rule_id)
    except ValidationError as exc:
        web.db.rollback()
        return _finding_page(web, ctx, svc.finding(audit_id, finding_id), error=str(exc))
    web.db.commit()
    return redirect("/imports/" + str(int(copy.id)) + "/changes")


def report_response(
    web: Web, ctx: AuthContext, audit_id: int, report_format: ReportFormat
) -> Response:
    """Rapport d'une analyse, mis en forme une fois la transaction terminée."""
    weighting = weights(web.state.settings)
    data = _service(web, ctx).report(audit_id, report_format, weighting)
    web.db.commit()
    report = render_report(data, report_format)
    filename = f"audit-{int(audit_id)}.{report.extension}"
    return download(report.content, filename, report.media_type)


@router.get("/audits/{audit_id}/report")
def audit_report(
    web: Web, ctx: Ctx, audit_id: int, report_format: Annotated[ReportFormat, Query(alias="format")]
) -> Response:
    """Téléchargement d'un rapport : PDF, Word, Excel, CSV, HTML ou JSON."""
    return report_response(web, ctx, audit_id, report_format)
