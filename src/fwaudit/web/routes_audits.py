"""Pages des audits : lancement depuis la fiche d'un import, résultat, rapports téléchargeables.

L'évaluation a lieu dans le worker ; les contrôles d'accès par périmètre sont faits par
:class:`~fwaudit.audit_runs.service.AuditRunService`.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import Field, StringConstraints

from fwaudit.audit_runs.service import AuditRunService
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import AuditRunRow, JobRow
from fwaudit.reports.formats import ReportFormat
from fwaudit.reports.view import ReportInfo, build_view
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_imports import detail_page, download

router = APIRouter()
MAX_FINDINGS_SHOWN = 1000


def audit_url(audit_id: int) -> str:
    """Chemin de la page d'un audit (préfixe constant, identifiant entier)."""
    return "/audits/" + str(int(audit_id))


def _service(web: Web, ctx: AuthContext) -> AuditRunService:
    return AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)


class AuditForm(CsrfForm):
    """Formulaire de lancement d'un audit : packs cochés."""

    packs: list[Annotated[str, StringConstraints(max_length=32)]] = Field(
        default_factory=list, max_length=20
    )


@router.post("/imports/{import_id}/audits")
def run_audit(web: Web, ctx: Ctx, import_id: int, form: Annotated[AuditForm, Form()]) -> Response:
    """Lance l'audit d'un import par les packs cochés."""
    check_csrf(web.token, form.csrf_token)
    try:
        row = _service(web, ctx).create(import_id, form.packs)
    except ValidationError as exc:
        web.db.rollback()
        return detail_page(web, ctx, import_id, audit_error=str(exc))
    web.db.commit()
    return redirect(audit_url(row.id))


def _job_state(web: Web, row: AuditRunRow) -> str | None:
    job = web.db.get(JobRow, row.job_id) if row.job_id else None
    return job.state if job else None


@router.get("/audits/{audit_id}", response_class=HTMLResponse)
def audit_detail(web: Web, ctx: Ctx, audit_id: int) -> Response:
    """Page d'un audit : état, synthèse, avertissements et constats."""
    svc = _service(web, ctx)
    row = svc.get(audit_id)
    view = None
    if row.status == "succeeded":
        info = ReportInfo("", row.config_import.filename, web.state.clock.now(), ctx.username)
        view = build_view(svc.result(row), info)
    return web.render(
        "audits/detail.html",
        ctx=ctx,
        row=row,
        view=view,
        job_state=_job_state(web, row),
        max_findings=MAX_FINDINGS_SHOWN,
        formats=list(ReportFormat),
        can_export=ctx.can(Permission.REPORT_EXPORT, row.config_import.perimeter.path),
    )


@router.get("/audits/{audit_id}/report")
def audit_report(
    web: Web, ctx: Ctx, audit_id: int, report_format: Annotated[ReportFormat, Query(alias="format")]
) -> Response:
    """Téléchargement du rapport d'un audit (HTML, PDF, CSV ou JSON)."""
    report = _service(web, ctx).report(audit_id, report_format)
    web.db.commit()
    return download(report.content, report.filename, report.media_type)
