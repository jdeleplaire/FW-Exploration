"""API des audits : packs installés, lancement, consultation et rapports.

Authentification par la session de l'interface ; les requêtes modifiantes exigent l'en-tête
``X-CSRF-Token``. Les contrôles d'accès par projet sont faits par
:class:`~fwaudit.audit_runs.service.AuditRunService`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Header, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from fwaudit.audit.result import AuditResult
from fwaudit.audit.rules import PackManifest
from fwaudit.audit_runs.service import AuditRunService, available_packs
from fwaudit.db.models import AuditRunRow
from fwaudit.reports.formats import ReportFormat
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import check_csrf
from fwaudit.web.routes_imports import download

router = APIRouter(prefix="/api/v1", tags=["audits"])
CsrfHeader = Annotated[str, Header(alias="X-CSRF-Token", max_length=128)]


class AuditRequest(BaseModel):
    """Demande d'audit ; sans ``packs``, tous les packs installés sont appliqués."""

    model_config = ConfigDict(extra="forbid")

    packs: list[Annotated[str, Field(max_length=32)]] | None = Field(default=None, max_length=20)


class AuditOut(BaseModel):
    """Audit exposé par l'API (synthèse, sans le résultat détaillé)."""

    id: int
    import_id: int
    status: str
    packs: dict[str, str]
    summary: dict[str, int] | None
    error: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, row: AuditRunRow) -> AuditOut:
        """Construit la représentation d'une ligne."""
        return cls(
            id=row.id,
            import_id=row.import_id,
            status=row.status,
            packs=dict(row.packs.get("requested", {})),
            summary=row.summary,
            error=row.error,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


class AuditDetail(AuditOut):
    """Audit avec son résultat complet (constats, bilan par règle, couverture)."""

    result: AuditResult | None


def _service(web: Web, ctx: Ctx) -> AuditRunService:
    return AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)


@router.get("/audit-packs")
def list_packs(web: Web, _ctx: Ctx) -> list[PackManifest]:
    """Packs de règles installés."""
    return available_packs(web.state.settings.rules_dir)


@router.post("/imports/{import_id}/audits", status_code=202)
def create_audit(
    web: Web, ctx: Ctx, csrf: CsrfHeader, import_id: int, body: AuditRequest
) -> AuditOut:
    """Lance l'audit d'un import ; l'évaluation est asynchrone (suivre ``status``)."""
    check_csrf(web.token, csrf)
    row = _service(web, ctx).create(import_id, body.packs)
    web.db.commit()
    return AuditOut.of(row)


@router.get("/imports/{import_id}/audits")
def list_audits(web: Web, ctx: Ctx, import_id: int) -> list[AuditOut]:
    """Audits d'un import, du plus récent au plus ancien."""
    return [AuditOut.of(r) for r in _service(web, ctx).list_for_import(import_id)]


@router.get("/audits/{audit_id}")
def get_audit(web: Web, ctx: Ctx, audit_id: int) -> AuditDetail:
    """Détail d'un audit et, une fois terminé, son résultat."""
    svc = _service(web, ctx)
    row = svc.get(audit_id)
    result = svc.result(row) if row.status == "succeeded" and not svc.outdated(row) else None
    data: dict[str, Any] = AuditOut.of(row).model_dump()
    return AuditDetail(**data, result=result)


@router.get("/audits/{audit_id}/report")
def get_report(
    web: Web,
    ctx: Ctx,
    audit_id: int,
    report_format: Annotated[ReportFormat, Query(alias="format")] = ReportFormat.JSON,
) -> Response:
    """Rapport d'un audit (HTML, PDF, CSV ou JSON)."""
    report = _service(web, ctx).report(audit_id, report_format)
    web.db.commit()
    return download(report.content, report.filename, report.media_type)
