"""Tâche ``config.import`` : analyse bornée d'un fichier déposé et enregistrement du modèle neutre.

Un fichier refusé par le parseur (format invalide, hostile, trop coûteux) est un résultat, pas une
panne : l'import passe à l'état ``failed`` avec le motif et la tâche réussit.
"""

from __future__ import annotations

import json
from typing import Any

from fwaudit.core.crypto import open_blob
from fwaudit.core.errors import ValidationError
from fwaudit.db import audit_log
from fwaudit.db.jobs import JobContext
from fwaudit.db.models import ConfigImportRow
from fwaudit.imports.analysis import analyse
from fwaudit.imports.index import ModelIndex
from fwaudit.imports.service import IMPORT_JOB, blob_context, document_stats
from fwaudit.model import to_json
from fwaudit.parsers.archive import ArchiveLimits
from fwaudit.parsers.base import ParseRequest, ParseResult

__all__ = ["IMPORT_JOB", "run_import_job"]


def _analyse(context: JobContext, row: ConfigImportRow) -> ParseResult:
    """Déchiffre l'original, libère la base, puis analyse."""
    data = open_blob(context.keys.box, row.original, context=blob_context(row.sha256))
    request = ParseRequest(
        data=data,
        filename=row.filename,
        imported_at=row.created_at,
        fingerprint_key=context.keys.fingerprint_key,
        max_elements=context.settings.max_xml_elements,
        archive_limits=ArchiveLimits(
            max_bytes=context.settings.max_archive_mb * 1024 * 1024,
            max_files=context.settings.max_archive_files,
            max_ratio=context.settings.max_archive_ratio,
            max_kept_bytes=context.settings.max_archive_kept_mb * 1024 * 1024,
        ),
    )
    context.release()
    return analyse(row.parser, request, timeout_seconds=context.settings.parse_timeout_seconds)


def run_import_job(context: JobContext) -> dict[str, Any]:
    """Exécute l'analyse de l'import désigné par la tâche et enregistre le résultat."""
    import_id = int(context.params["import_id"])
    row = context.session.get(ConfigImportRow, import_id)
    if row is None:  # supprimé avant traitement
        return {"status": "skipped"}
    result: ParseResult | None = None
    index: ModelIndex | None = None
    error: str | None = None
    try:
        result = _analyse(context, row)
        index = ModelIndex.of(import_id, result.document)
    except ValidationError as exc:
        error = str(exc)[:2000]
    context.release()
    row = context.session.get(ConfigImportRow, row.id, populate_existing=True)
    if row is None:  # supprimé pendant l'analyse
        return {"status": "skipped"}
    details: dict[str, Any]
    if result is None or index is None:
        row.status, row.error = "failed", error
        details = {"error": error}
    else:
        row.status, row.error = "succeeded", None
        row.document = json.loads(to_json(result.document))
        row.report = result.report.model_dump(mode="json")
        row.stats = document_stats(result.document, result.report)
        row.parser_version = result.document.meta.parser_version
        row.vendor = result.document.meta.detected_vendor.value
        details = {"issues": row.stats["issues"]}
        index.store(context.session)
    row.updated_at = context.clock.now()
    audit_log.append_event(
        context.session,
        context.clock,
        actor="system",
        action=f"config.import.{row.status}",
        target=f"import:{row.id}",
        details={"project": row.project_id, **details},
    )
    context.session.flush()
    return {"status": row.status, "import_id": row.id}
