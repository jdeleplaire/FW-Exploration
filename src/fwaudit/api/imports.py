"""API ``/api/v1/imports`` : dépôt, consultation, exports et suppression des imports.

Authentification par la session de l'interface ; les requêtes modifiantes exigent l'en-tête
``X-CSRF-Token`` (valeur fournie par ``GET /api/v1/me``). Les contrôles d'accès par périmètre
sont faits par :class:`~fwaudit.imports.service.ImportService`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, Header, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from fwaudit.db.models import ConfigImportRow
from fwaudit.imports.service import ImportService
from fwaudit.model.report import ConversionIssue
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import check_csrf
from fwaudit.web.routes_imports import attachment, read_limited

router = APIRouter(prefix="/api/v1/imports", tags=["imports"])
CsrfHeader = Annotated[str, Header(alias="X-CSRF-Token", max_length=128)]


class ImportOut(BaseModel):
    """Import exposé par l'API (jamais l'original ni le NIR complet)."""

    id: int
    perimeter_path: str
    filename: str
    sha256: str
    size: int
    status: str
    parser: str
    parser_version: str | None
    vendor: str | None
    stats: dict[str, Any] | None
    error: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, row: ConfigImportRow) -> ImportOut:
        """Construit la représentation d'une ligne."""
        return cls(
            id=row.id,
            perimeter_path=row.perimeter.path,
            filename=row.filename,
            sha256=row.sha256,
            size=row.size,
            status=row.status,
            parser=row.parser,
            parser_version=row.parser_version,
            vendor=row.vendor,
            stats=row.stats,
            error=row.error,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


class ImportDetail(ImportOut):
    """Import avec son rapport d'analyse."""

    issues: list[ConversionIssue]


def _service(web: Web, ctx: Ctx) -> ImportService:
    return ImportService(web.db, web.state.clock, ctx)


@router.get("")
def list_imports(
    web: Web,
    ctx: Ctx,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000_000)] = 0,
) -> list[ImportOut]:
    """Imports des périmètres visibles, du plus récent au plus ancien."""
    return [ImportOut.of(r) for r in _service(web, ctx).list_visible(limit=limit, offset=offset)]


@router.post("", status_code=202)
async def create_import(
    web: Web,
    ctx: Ctx,
    csrf: CsrfHeader,
    file: Annotated[UploadFile, File()],
    perimeter_id: Annotated[int, Form()],
) -> ImportOut:
    """Dépose un fichier ; l'analyse est asynchrone (suivre ``status``)."""
    check_csrf(web.token, csrf)
    data = await read_limited(file, web.state.settings)
    row = _service(web, ctx).create(perimeter_id, file.filename, data, web.state.box)
    web.db.commit()
    return ImportOut.of(row)


@router.get("/{import_id}")
def get_import(web: Web, ctx: Ctx, import_id: int) -> ImportDetail:
    """Détail d'un import et rapport d'analyse."""
    svc = _service(web, ctx)
    row = svc.get(import_id)
    return ImportDetail(**ImportOut.of(row).model_dump(), issues=list(svc.report(row).issues))


@router.get("/{import_id}/nir")
def get_nir(web: Web, ctx: Ctx, import_id: int) -> Response:
    """NIR de l'import (JSON canonique)."""
    export = _service(web, ctx).export_nir(import_id)
    web.db.commit()
    return attachment(export)


@router.get("/{import_id}/export")
def get_native(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Configuration native régénérée depuis le NIR (export seulement)."""
    export, _report = _service(web, ctx).export_native(import_id)
    web.db.commit()
    return attachment(export)


@router.delete("/{import_id}", status_code=204)
def delete_import(web: Web, ctx: Ctx, csrf: CsrfHeader, import_id: int) -> Response:
    """Supprime un import."""
    check_csrf(web.token, csrf)
    _service(web, ctx).delete(import_id)
    web.db.commit()
    return Response(status_code=204)
