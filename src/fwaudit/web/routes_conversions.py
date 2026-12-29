"""Pages des conversions : lancement, comparaison côte à côte, acquittement, exports.

Le calcul a lieu dans le worker et la comparaison est rendue côté serveur, sans JavaScript
(ADR-0006). Les contrôles d'accès par périmètre sont faits par
:class:`~fwaudit.conversion_runs.service.ConversionRunService`.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import Field

from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.conversion.result import ContextComparison, ConversionResult, RuleComparison, Status
from fwaudit.conversion_runs.service import MAX_REASON, ConversionRunService
from fwaudit.core.errors import ValidationError
from fwaudit.db.models import ConversionRunRow, JobRow
from fwaudit.model.base import Vendor
from fwaudit.reports.conversion import OPENS, STATUS_LABELS, VENDOR_LABELS, sorted_issues
from fwaudit.reports.formats import ReportFormat
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect
from fwaudit.web.routes_imports import attachment, detail_page, download

router = APIRouter()
MAX_ISSUES_SHOWN = 500
MAX_ROWS_SHOWN = 500


class Shown(StrEnum):
    """Règles affichées dans la comparaison."""

    CHANGES = "changes"
    ALL = "all"


class ConversionForm(CsrfForm):
    """Formulaire de lancement d'une conversion."""

    device_id: str = Field(max_length=64)
    target: str = Field(max_length=32)


class AcknowledgeForm(CsrfForm):
    """Acquittement des points bloquants, avec son motif."""

    reason: str = Field(default="", max_length=MAX_REASON)


def conversion_url(conversion_id: int) -> str:
    """Chemin de la page d'une conversion (préfixe constant, identifiant entier)."""
    return "/conversions/" + str(int(conversion_id))


def _service(web: Web, ctx: AuthContext) -> ConversionRunService:
    return ConversionRunService(web.db, web.state.clock, ctx)


@router.post("/imports/{import_id}/conversions")
def run_conversion(
    web: Web, ctx: Ctx, import_id: int, form: Annotated[ConversionForm, Form()]
) -> Response:
    """Lance la conversion d'un équipement de l'import."""
    check_csrf(web.token, form.csrf_token)
    try:
        row = _service(web, ctx).create(import_id, form.device_id, form.target)
    except ValidationError as exc:
        web.db.rollback()
        return detail_page(web, ctx, import_id, conversion_error=str(exc))
    web.db.commit()
    return redirect(conversion_url(row.id))


def _job_state(web: Web, row: ConversionRunRow) -> str | None:
    job = web.db.get(JobRow, row.job_id) if row.job_id else None
    return job.state if job else None


def _select(
    rows: tuple[RuleComparison, ...], shown: Shown, budget: int
) -> tuple[list[RuleComparison], int]:
    """Règles à afficher, dans la limite ``budget``, et nombre de règles laissées de côté."""
    wanted = [r for r in rows if shown is Shown.ALL or r.status is not Status.IDENTICAL]
    return wanted[:budget], max(0, len(wanted) - budget)


def _contexts(result: ConversionResult, shown: Shown) -> tuple[list[dict[str, Any]], int]:
    """Comparaison affichée par contexte, et nombre de règles au-delà de la limite."""
    budget, hidden = MAX_ROWS_SHOWN, 0

    def section(context: ContextComparison) -> dict[str, Any]:
        nonlocal budget, hidden
        rules, more = _select(context.rules, shown, budget)
        budget -= len(rules)
        nat_rules, more_nat = _select(context.nat_rules, shown, budget)
        budget -= len(nat_rules)
        hidden += more + more_nat
        return {"context": context, "rules": rules, "nat_rules": nat_rules}

    return [section(context) for context in result.contexts], hidden


def _page(
    web: Web,
    ctx: AuthContext,
    conversion_id: int,
    shown: Shown = Shown.CHANGES,
    error: str | None = None,
) -> Response:
    svc = _service(web, ctx)
    row = svc.get(conversion_id)
    path = row.config_import.perimeter.path
    result = svc.result(row) if row.status == "succeeded" else None
    issues = sorted_issues(result) if result else []
    contexts, hidden = _contexts(result, shown) if result else ([], 0)
    statuses = [(STATUS_LABELS[s], n) for s, n in result.statuses().items() if n] if result else []
    can_convert = ctx.can(Permission.CONVERSION_RUN, path)
    return web.render(
        "conversions/detail.html",
        ctx=ctx,
        row=row,
        result=result,
        job_state=_job_state(web, row),
        issues=issues[:MAX_ISSUES_SHOWN],
        issues_total=len(issues),
        contexts=contexts,
        hidden_rows=hidden,
        shown=shown.value,
        statuses=statuses,
        status_labels=STATUS_LABELS,
        target_label=VENDOR_LABELS[Vendor(row.target)],
        opens=OPENS,
        formats=list(ReportFormat),
        max_reason=MAX_REASON,
        exportable=svc.exportable(row),
        acknowledged_by=svc.acknowledged_by(row),
        can_convert=can_convert,
        can_export=ctx.can(Permission.REPORT_EXPORT, path),
        error=error,
        status_code=400 if error else 200,
    )


@router.get("/conversions/{conversion_id}", response_class=HTMLResponse)
def conversion_detail(
    web: Web, ctx: Ctx, conversion_id: int, rules: Annotated[Shown, Query()] = Shown.CHANGES
) -> Response:
    """Page d'une conversion : points à reprendre et comparaison avant / après."""
    return _page(web, ctx, conversion_id, rules)


@router.post("/conversions/{conversion_id}/acknowledge")
def acknowledge(
    web: Web, ctx: Ctx, conversion_id: int, form: Annotated[AcknowledgeForm, Form()]
) -> Response:
    """Acquitte les points bloquants : la configuration devient exportable."""
    check_csrf(web.token, form.csrf_token)
    try:
        _service(web, ctx).acknowledge(conversion_id, form.reason)
    except ValidationError as exc:
        web.db.rollback()
        return _page(web, ctx, conversion_id, error=str(exc))
    web.db.commit()
    return redirect(conversion_url(conversion_id))


@router.get("/conversions/{conversion_id}/export")
def export(web: Web, ctx: Ctx, conversion_id: int) -> Response:
    """Téléchargement de la configuration convertie (export seulement)."""
    found = _service(web, ctx).export(conversion_id)
    web.db.commit()
    return attachment(found)


@router.get("/conversions/{conversion_id}/report")
def conversion_report(
    web: Web,
    ctx: Ctx,
    conversion_id: int,
    report_format: Annotated[ReportFormat, Query(alias="format")],
) -> Response:
    """Téléchargement du rapport d'une conversion (HTML, PDF, CSV ou JSON)."""
    report = _service(web, ctx).report(conversion_id, report_format)
    web.db.commit()
    return download(report.content, report.filename, report.media_type)
