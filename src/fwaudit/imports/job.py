"""Tâche ``config.import`` : analyse isolée d'un fichier déposé et enregistrement du NIR.

Un fichier refusé par le parseur (format invalide, hostile, trop coûteux) est un résultat, pas une
panne : l'import passe à l'état ``failed`` avec le motif, et la tâche réussit sans nouvel essai.
Seules les erreurs d'infrastructure (clé, base) font échouer la tâche.
"""

from __future__ import annotations

import json
from typing import Any

from fwaudit.core.crypto import open_blob
from fwaudit.core.errors import ValidationError
from fwaudit.db import audit_log
from fwaudit.db.jobs import JobContext
from fwaudit.db.models import ConfigImportRow
from fwaudit.imports.sandbox import IsolatedResult, Limits, run_isolated
from fwaudit.imports.service import IMPORT_JOB, blob_context, document_stats
from fwaudit.model import to_json
from fwaudit.parsers.base import ParseRequest

__all__ = ["IMPORT_JOB", "run_import_job"]


def _analyse(context: JobContext, row: ConfigImportRow) -> IsolatedResult:
    """Déchiffre l'original et l'analyse dans le sous-processus borné."""
    data = open_blob(context.keys.box, row.original, context=blob_context(row.sha256))
    request = ParseRequest(
        data=data,
        filename=row.filename,
        imported_at=row.created_at,
        fingerprint_key=context.keys.fingerprint_key,
    )
    limits = Limits(
        timeout_seconds=context.settings.parse_timeout_seconds,
        memory_mb=context.settings.parse_memory_mb,
    )
    return run_isolated(row.parser, request, limits)


def run_import_job(context: JobContext) -> dict[str, Any]:
    """Exécute l'analyse de l'import désigné par la tâche et enregistre le résultat."""
    row = context.session.get(ConfigImportRow, int(context.params["import_id"]))
    if row is None:  # supprimé avant traitement
        return {"status": "skipped"}
    details: dict[str, Any]
    try:
        result = _analyse(context, row)
    except ValidationError as exc:
        row.status = "failed"
        row.error = str(exc)[:2000]
        details = {"error": row.error}
    else:
        row.status = "succeeded"
        row.error = None
        row.document = json.loads(to_json(result.document))
        row.report = result.report.model_dump(mode="json")
        row.stats = document_stats(result.document, result.report)
        row.parser_version = result.document.meta.parser_version
        row.vendor = result.document.meta.detected_vendor.value
        details = {"issues": row.stats["issues"]}
    row.updated_at = context.clock.now()
    audit_log.append_event(
        context.session,
        context.clock,
        actor="system",
        action=f"config.import.{row.status}",
        target=f"import:{row.id}",
        details={"perimeter": row.perimeter.path, **details},
    )
    context.session.flush()
    return {"status": row.status, "import_id": row.id}
