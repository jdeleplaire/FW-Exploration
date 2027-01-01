"""Tâche ``audit.run`` : évaluation des packs de règles sur le NIR d'un import.

Le NIR stocké a été validé à l'import et l'évaluation est bornée (analyse de masquage plafonnée) :
elle s'exécute dans le worker. Un pack devenu introuvable ou invalide entre
la demande et l'exécution est un résultat (audit ``failed`` avec le motif), pas une panne.
"""

from __future__ import annotations

import json
from typing import Any

from fwaudit.audit.engine import evaluate
from fwaudit.audit.loader import PackError, load_packs
from fwaudit.audit.result import AuditResult
from fwaudit.audit_runs.findings import store
from fwaudit.audit_runs.service import AUDIT_JOB
from fwaudit.core.errors import ValidationError
from fwaudit.db import audit_log
from fwaudit.db.jobs import JobContext
from fwaudit.db.models import AuditRunRow
from fwaudit.editing.document import current_document
from fwaudit.model import from_json

__all__ = ["AUDIT_JOB", "run_audit_job"]


def _evaluate(context: JobContext, row: AuditRunRow) -> AuditResult:
    """Évalue les packs demandés sur le NIR de l'import."""
    row.revision = row.config_import.revision
    document = current_document(context.session, row.config_import)
    if document is None:
        raise ValidationError("l'import n'a plus de NIR")
    requested = sorted(row.packs.get("requested", {}))
    context.release()
    packs = load_packs(context.settings.rules_dir, requested)
    return evaluate(from_json(json.dumps(document)), packs, now=context.clock.now())


def run_audit_job(context: JobContext) -> dict[str, Any]:
    """Exécute l'audit désigné par la tâche et enregistre le résultat."""
    row = context.session.get(AuditRunRow, int(context.params["audit_id"]))
    if row is None:  # import supprimé entre-temps (suppression en cascade)
        return {"status": "skipped"}
    result: AuditResult | None = None
    error: str | None = None
    try:
        result = _evaluate(context, row)
    except (PackError, ValidationError) as exc:
        error = str(exc)[:2000]
    context.release()
    row = context.session.get(AuditRunRow, row.id, populate_existing=True)
    if row is None:  # import supprimé pendant l'évaluation
        return {"status": "skipped"}
    details: dict[str, Any]
    if result is None:
        row.status, row.error = "failed", error
        details = {"error": error}
    else:
        row.status, row.error = "succeeded", None
        store(context.session, row, result)
        details = {"findings": row.summary}
    row.updated_at = context.clock.now()
    audit_log.append_event(
        context.session,
        context.clock,
        actor="system",
        action=f"audit.run.{row.status}",
        target=f"audit:{row.id}",
        details={"project": row.config_import.project_id, "import": row.import_id, **details},
    )
    context.session.flush()
    return {"status": row.status, "audit_id": row.id}
