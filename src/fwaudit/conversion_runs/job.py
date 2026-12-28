"""Tâche ``conversion.run`` : conversion d'un équipement et enregistrement du résultat.

La configuration produite est relue comme un fichier importé : même détection de format, même
sous-processus borné (ADR-0008). Une conversion impossible est un résultat (état ``failed`` et
motif), pas une panne : la tâche réussit sans nouvel essai.
"""

from __future__ import annotations

import json
from typing import Any

from fwaudit.conversion.engine import Conversion, convert
from fwaudit.conversion_runs.service import CONVERSION_JOB
from fwaudit.core.errors import ValidationError
from fwaudit.db import audit_log
from fwaudit.db.jobs import JobContext
from fwaudit.db.models import ConversionRunRow
from fwaudit.imports.sandbox import Limits, run_isolated
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument, from_json
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.registry import detect_parser

__all__ = ["CONVERSION_JOB", "run_conversion_job"]


def _convert(context: JobContext, row: ConversionRunRow) -> Conversion:
    """Convertit l'équipement demandé, relecture isolée comprise."""
    if row.config_import.document is None:
        msg = "l'import n'a plus de NIR"
        raise ValidationError(msg)
    limits = Limits(
        timeout_seconds=context.settings.parse_timeout_seconds,
        memory_mb=context.settings.parse_memory_mb,
    )

    def read(data: bytes, filename: str) -> NirDocument:
        request = ParseRequest(
            data=data,
            filename=filename,
            imported_at=context.clock.now(),
            fingerprint_key=context.keys.fingerprint_key,
        )
        return run_isolated(detect_parser(data).name, request, limits).document

    document = from_json(json.dumps(row.config_import.document))
    return convert(document, row.device_id, Vendor(row.target), read)


def run_conversion_job(context: JobContext) -> dict[str, Any]:
    """Exécute la conversion désignée par la tâche et enregistre son résultat."""
    row = context.session.get(ConversionRunRow, int(context.params["conversion_id"]))
    if row is None:  # import supprimé avant traitement
        return {"status": "skipped"}
    details: dict[str, Any]
    try:
        conversion = _convert(context, row)
    except ValidationError as exc:
        row.status, row.error = "failed", str(exc)[:2000]
        details = {"error": row.error}
    else:
        row.status, row.error = "succeeded", None
        row.output = conversion.text
        row.result = conversion.result.model_dump(mode="json")
        row.summary = conversion.result.summary()
        details = {"issues": row.summary, "sha256": conversion.result.sha256}
    row.updated_at = context.clock.now()
    audit_log.append_event(
        context.session,
        context.clock,
        actor="system",
        action=f"conversion.run.{row.status}",
        target=f"conversion:{row.id}",
        details={
            "perimeter": row.config_import.perimeter.path,
            "import": row.import_id,
            "target": row.target,
            **details,
        },
    )
    context.session.flush()
    return {"status": row.status, "conversion_id": row.id}
