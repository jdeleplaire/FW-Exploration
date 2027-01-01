"""Pages des imports de configurations : dépôt, liste, détail, exports, suppression.

Aucune analyse n'a lieu dans le processus web : le fichier est chiffré, mis en file, puis analysé
par le worker. Les contrôles d'accès par projet sont faits par
:class:`~fwaudit.imports.service.ImportService`.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.responses import HTMLResponse, Response

from fwaudit.audit_runs.service import AuditRunService, available_packs
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.config import Settings
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db.models import ConfigImportRow, JobRow, Project
from fwaudit.imports.service import Export, ImportService, native_export_available
from fwaudit.model.report import Severity
from fwaudit.web.deps import Ctx, Web
from fwaudit.web.render import CsrfForm, check_csrf, redirect

router = APIRouter(prefix="/imports")
PAGE_SIZE = 50
MAX_ISSUES_SHOWN = 500
CHUNK = 1024 * 1024
SEVERITY_RANK = {severity: rank for rank, severity in enumerate(reversed(Severity))}


def read_limited(upload: UploadFile, settings: Settings) -> bytes:
    """Lit le fichier téléversé par blocs, en refusant tout dépassement de la taille maximale.

    Raises:
        ValidationError: fichier plus volumineux que ``max_config_mb``.
    """
    limit = settings.max_config_mb * CHUNK
    chunks: list[bytes] = []
    size = 0
    while chunk := upload.file.read(CHUNK):
        size += len(chunk)
        if size > limit:
            msg = f"Fichier trop volumineux (maximum {settings.max_config_mb} Mio)."
            raise ValidationError(msg)
        chunks.append(chunk)
    return b"".join(chunks)


def import_url(import_id: int) -> str:
    """Chemin de la fiche d'un import.

    Préfixe constant et identifiant entier : aucune redirection ouverte possible.
    """
    return "/imports/" + str(int(import_id))


def download(content: str | bytes, filename: str, media_type: str) -> Response:
    """Réponse de téléchargement ; le nom proposé est réduit à ``[A-Za-z0-9._-]``."""
    safe = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in filename)
    return Response(
        content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{safe}"'},
    )


def attachment(export: Export) -> Response:
    """Réponse de téléchargement d'un export d'import."""
    return download(export.content, export.filename, export.media_type)


def _service(web: Web, ctx: AuthContext) -> ImportService:
    return ImportService(web.db, web.state.clock, ctx)


def audit_panel(web: Web, ctx: AuthContext, row: ConfigImportRow) -> dict[str, Any]:
    """Section « Audits » de la fiche : audits passés, packs installés, droit de lancer."""
    if row.status != "succeeded":
        return {"audits": [], "packs": [], "can_audit": False}
    svc = AuditRunService(web.db, web.state.clock, ctx, web.state.settings.rules_dir)
    can_audit = svc.can_run(row)
    return {
        "audits": svc.list_for_import(row.id),
        "packs": available_packs(web.state.settings.rules_dir) if can_audit else [],
        "can_audit": can_audit,
    }


def list_page(
    web: Web, ctx: AuthContext, project_id: int, page: int = 1, *, error: str | None = None
) -> Response:
    """Page d'un projet : imports et formulaire de dépôt ; « introuvable » s'il est invisible."""
    project = web.db.get(Project, project_id)
    if project is None or not ctx.can(Permission.CONFIG_VIEW, project_id):
        raise NotFoundError(f"project:{project_id}")
    rows = _service(web, ctx).list_visible(
        limit=PAGE_SIZE + 1, offset=(page - 1) * PAGE_SIZE, project_id=project_id
    )
    return web.render(
        "imports/list.html",
        ctx=ctx,
        project=project,
        imports=rows[:PAGE_SIZE],
        ready=_service(web, ctx).latest_ready(project_id),
        has_next=len(rows) > PAGE_SIZE,
        page=page,
        can_import=ctx.can(Permission.CONFIG_IMPORT, project_id),
        max_mb=web.state.settings.max_config_mb,
        error=error,
        status_code=400 if error else 200,
    )


def _job_state(web: Web, row: ConfigImportRow) -> str | None:
    job = web.db.get(JobRow, row.job_id) if row.job_id else None
    return job.state if job else None


@router.post("")
def upload(
    web: Web,
    ctx: Ctx,
    file: Annotated[UploadFile, File()],
    project_id: Annotated[int, Form()],
    csrf_token: Annotated[str | None, Form(max_length=128)] = None,
) -> Response:
    """Dépose un fichier de configuration et met son analyse en file."""
    check_csrf(web.token, csrf_token)
    try:
        data = read_limited(file, web.state.settings)
        row = _service(web, ctx).create(project_id, file.filename, data, web.state.box)
    except ValidationError as exc:
        web.db.rollback()
        return list_page(web, ctx, project_id, error=str(exc))
    web.db.commit()
    return redirect(import_url(row.id))


def detail_page(
    web: Web,
    ctx: AuthContext,
    import_id: int,
    *,
    audit_error: str | None = None,
) -> Response:
    """Fiche d'un import ; les erreurs signalent un lancement refusé (statut 400)."""
    svc = _service(web, ctx)
    row = svc.get(import_id)
    issues = sorted(svc.report(row).issues, key=lambda i: SEVERITY_RANK[i.severity])
    return web.render(
        "imports/detail.html",
        ctx=ctx,
        row=row,
        job_state=_job_state(web, row),
        issues=issues[:MAX_ISSUES_SHOWN],
        issues_total=len(issues),
        can_delete=ctx.can(Permission.CONFIG_DELETE, row.project_id),
        native_export=native_export_available(row),
        can_export=ctx.can(Permission.CONFIG_EXPORT, row.project_id),
        audit_error=audit_error,
        status_code=400 if audit_error else 200,
        **audit_panel(web, ctx, row),
    )


@router.get("/{import_id}", response_class=HTMLResponse)
def detail(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Fiche d'un import : état, synthèse, rapport d'analyse et audits."""
    return detail_page(web, ctx, import_id)


@router.get("/{import_id}/nir")
def download_nir(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Téléchargement du NIR (JSON canonique)."""
    export = _service(web, ctx).export_nir(import_id)
    web.db.commit()
    return attachment(export)


@router.get("/{import_id}/export")
def download_native(web: Web, ctx: Ctx, import_id: int) -> Response:
    """Téléchargement de la configuration native régénérée (export seulement)."""
    export, _report = _service(web, ctx).export_native(import_id)
    web.db.commit()
    return attachment(export)


@router.post("/{import_id}/delete")
def delete(web: Web, ctx: Ctx, import_id: int, form: Annotated[CsrfForm, Form()]) -> Response:
    """Supprime un import."""
    check_csrf(web.token, form.csrf_token)
    svc = _service(web, ctx)
    project_id = svc.get(import_id).project_id
    svc.delete(import_id)
    web.db.commit()
    return redirect("/projects/" + str(int(project_id)))
