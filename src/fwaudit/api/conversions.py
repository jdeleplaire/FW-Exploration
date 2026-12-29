"""API des conversions : équipements, lancement, consultation, acquittement et exports.

Authentification par la session de l'interface ; les requêtes modifiantes exigent l'en-tête
``X-CSRF-Token``. Les contrôles d'accès par périmètre sont faits par
:class:`~fwaudit.conversion_runs.service.ConversionRunService`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Header, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from fwaudit.conversion.engine import rule_count, targets_for
from fwaudit.conversion.result import ConversionResult
from fwaudit.conversion_runs.service import MAX_REASON, ConversionRunService
from fwaudit.db.models import ConversionRunRow
from fwaudit.imports.service import ImportService
from fwaudit.model.base import Vendor
from fwaudit.reports.formats import ReportFormat
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import check_csrf
from fwaudit.web.routes_imports import attachment, download

router = APIRouter(prefix="/api/v1", tags=["conversions"])
CsrfHeader = Annotated[str, Header(alias="X-CSRF-Token", max_length=128)]


class ConversionRequest(BaseModel):
    """Demande de conversion d'un équipement."""

    model_config = ConfigDict(extra="forbid")

    device_id: str = Field(max_length=64)
    target: Vendor


class AcknowledgeRequest(BaseModel):
    """Acquittement motivé des points bloquants."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(max_length=MAX_REASON)


class DeviceOut(BaseModel):
    """Équipement convertible d'un import."""

    id: str
    name: str
    vendor: Vendor
    rules: int
    targets: list[Vendor]


class ConversionOut(BaseModel):
    """Conversion exposée par l'API (synthèse, sans le résultat détaillé)."""

    id: int
    import_id: int
    device_id: str
    device_name: str
    target: str
    status: str
    summary: dict[str, int] | None
    exportable: bool
    acknowledged_by: str | None
    acknowledged_at: datetime | None
    acknowledgement: str | None
    error: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, row: ConversionRunRow, svc: ConversionRunService) -> ConversionOut:
        """Construit la représentation d'une ligne."""
        return cls(
            id=row.id,
            import_id=row.import_id,
            device_id=row.device_id,
            device_name=row.device_name,
            target=row.target,
            status=row.status,
            summary=row.summary,
            exportable=svc.exportable(row),
            acknowledged_by=svc.acknowledged_by(row),
            acknowledged_at=row.acknowledged_at,
            acknowledgement=row.acknowledgement,
            error=row.error,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


class ConversionDetail(ConversionOut):
    """Conversion avec son résultat complet (points relevés, comparaison par règle)."""

    result: ConversionResult | None


def _service(web: Web, ctx: Ctx) -> ConversionRunService:
    return ConversionRunService(web.db, web.state.clock, ctx)


@router.get("/imports/{import_id}/devices")
def list_devices(web: Web, ctx: Ctx, import_id: int) -> list[DeviceOut]:
    """Équipements d'un import et constructeurs vers lesquels chacun peut être converti."""
    row = ImportService(web.db, web.state.clock, ctx).get(import_id)
    return [
        DeviceOut(
            id=d.id, name=d.name, vendor=d.vendor, rules=rule_count(d), targets=targets_for(d)
        )
        for d in ConversionRunService.devices(row)
    ]


@router.post("/imports/{import_id}/conversions", status_code=202)
def create_conversion(
    web: Web, ctx: Ctx, csrf: CsrfHeader, import_id: int, body: ConversionRequest
) -> ConversionOut:
    """Lance une conversion ; le calcul est asynchrone (suivre ``status``)."""
    check_csrf(web.token, csrf)
    svc = _service(web, ctx)
    row = svc.create(import_id, body.device_id, body.target.value)
    web.db.commit()
    return ConversionOut.of(row, svc)


@router.get("/imports/{import_id}/conversions")
def list_conversions(web: Web, ctx: Ctx, import_id: int) -> list[ConversionOut]:
    """Conversions d'un import, de la plus récente à la plus ancienne."""
    svc = _service(web, ctx)
    return [ConversionOut.of(r, svc) for r in svc.list_for_import(import_id)]


@router.get("/conversions/{conversion_id}")
def get_conversion(web: Web, ctx: Ctx, conversion_id: int) -> ConversionDetail:
    """Détail d'une conversion et, une fois terminée, son résultat."""
    svc = _service(web, ctx)
    row = svc.get(conversion_id)
    result = svc.result(row) if row.status == "succeeded" else None
    data: dict[str, Any] = ConversionOut.of(row, svc).model_dump()
    return ConversionDetail(**data, result=result)


@router.post("/conversions/{conversion_id}/acknowledge")
def acknowledge(
    web: Web, ctx: Ctx, csrf: CsrfHeader, conversion_id: int, body: AcknowledgeRequest
) -> ConversionOut:
    """Acquitte les points bloquants d'une conversion."""
    check_csrf(web.token, csrf)
    svc = _service(web, ctx)
    row = svc.acknowledge(conversion_id, body.reason)
    web.db.commit()
    return ConversionOut.of(row, svc)


@router.get("/conversions/{conversion_id}/export")
def export(web: Web, ctx: Ctx, conversion_id: int) -> Response:
    """Configuration convertie (refusée tant qu'un point bloquant n'est pas acquitté)."""
    found = _service(web, ctx).export(conversion_id)
    web.db.commit()
    return attachment(found)


@router.get("/conversions/{conversion_id}/report")
def get_report(
    web: Web,
    ctx: Ctx,
    conversion_id: int,
    report_format: Annotated[ReportFormat, Query(alias="format")] = ReportFormat.JSON,
) -> Response:
    """Rapport d'une conversion (HTML, PDF, CSV ou JSON)."""
    report = _service(web, ctx).report(conversion_id, report_format)
    web.db.commit()
    return download(report.content, report.filename, report.media_type)
