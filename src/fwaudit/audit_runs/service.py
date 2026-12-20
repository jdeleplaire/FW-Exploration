"""Service des audits : lancement, consultation et export des rapports d'un import.

Comme pour les imports, chaque opération vérifie la permission **sur le périmètre de l'import
audité** et laisse une trace dans le journal d'audit ; un audit hors des périmètres visibles est
signalé « introuvable ». L'évaluation elle-même a lieu dans le worker (tâche ``audit.run``).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.audit.loader import PackError, load_packs
from fwaudit.audit.result import AuditResult
from fwaudit.audit.rules import PackManifest
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log, jobs
from fwaudit.db.models import AuditRunRow, ConfigImportRow
from fwaudit.reports.formats import ReportFormat, render_report
from fwaudit.reports.view import ReportInfo

AUDIT_JOB = "audit.run"
REPORT_TITLE = "Rapport d'audit"
MAX_RUNS_LISTED = 50


@dataclass(frozen=True, slots=True)
class ReportFile:
    """Rapport prêt au téléchargement.

    Attributes:
        content: octets du fichier.
        filename: nom proposé.
        media_type: type MIME.
    """

    content: bytes
    filename: str
    media_type: str


def available_packs(rules_dir: Path) -> list[PackManifest]:
    """Manifestes des packs installés.

    Raises:
        PackError: répertoire absent ou pack invalide (erreur d'installation).
    """
    return [pack.manifest for pack in load_packs(rules_dir)]


class AuditRunService:
    """Opérations sur les audits, pour un utilisateur donné.

    Args:
        session: session de base de la requête.
        clock: horloge.
        ctx: contexte d'authentification de l'utilisateur.
        rules_dir: répertoire des packs de règles.
    """

    def __init__(self, session: Session, clock: Clock, ctx: AuthContext, rules_dir: Path) -> None:
        """Mémorise la session, l'horloge, l'utilisateur et le répertoire des règles."""
        self._db = session
        self._clock = clock
        self._ctx = ctx
        self._rules_dir = rules_dir

    def _import(self, import_id: int, permission: Permission) -> ConfigImportRow:
        row = self._db.get(ConfigImportRow, import_id)
        if row is None or not self._ctx.can(Permission.CONFIG_VIEW, row.perimeter.path):
            raise NotFoundError(f"import:{import_id}")
        self._ctx.require(permission, row.perimeter.path)
        return row

    def can_run(self, config_import: ConfigImportRow) -> bool:
        """Vrai si l'utilisateur peut auditer cet import."""
        return self._ctx.can(Permission.AUDIT_RUN, config_import.perimeter.path)

    def create(self, import_id: int, packs: Iterable[str] | None = None) -> AuditRunRow:
        """Demande l'audit d'un import réussi par les packs choisis (tous par défaut).

        Raises:
            NotFoundError: import invisible.
            PermissionDeniedError: audit non autorisé sur ce périmètre.
            ValidationError: import sans NIR, pack inconnu ou invalide.
        """
        config_import = self._import(import_id, Permission.AUDIT_RUN)
        if config_import.status != "succeeded":
            raise ValidationError("Seul un import analysé avec succès peut être audité.")
        wanted = sorted(set(packs)) if packs is not None else None
        try:
            loaded = load_packs(self._rules_dir, wanted)
        except PackError as exc:
            raise ValidationError(str(exc)) from exc
        if not loaded:
            raise ValidationError("Aucun pack de règles sélectionné.")
        selection = {p.manifest.id: p.manifest.version for p in loaded}
        now = self._clock.now()
        row = AuditRunRow(
            config_import=config_import,
            requested_by=self._ctx.user_id,
            status="queued",
            packs={"requested": selection},
            created_at=now,
            updated_at=now,
        )
        self._db.add(row)
        self._db.flush()
        job = jobs.enqueue(
            self._db,
            self._clock,
            kind=AUDIT_JOB,
            params={"audit_id": row.id},
            perimeter_id=config_import.perimeter_id,
            requested_by=self._ctx.user_id,
        )
        row.job_id = job.id
        self._audit("audit.run.requested", row, {"packs": selection})
        return row

    def list_for_import(self, import_id: int) -> list[AuditRunRow]:
        """Audits d'un import visible, du plus récent au plus ancien."""
        config_import = self._import(import_id, Permission.CONFIG_VIEW)
        stmt = (
            select(AuditRunRow)
            .where(AuditRunRow.import_id == config_import.id)
            .order_by(AuditRunRow.created_at.desc(), AuditRunRow.id.desc())
            .limit(MAX_RUNS_LISTED)
        )
        return list(self._db.scalars(stmt))

    def get(self, audit_id: int, permission: Permission = Permission.CONFIG_VIEW) -> AuditRunRow:
        """Audit ``audit_id`` si l'utilisateur détient ``permission`` sur son périmètre.

        Raises:
            NotFoundError: audit inexistant ou hors des périmètres de l'utilisateur.
            PermissionDeniedError: audit visible mais ``permission`` absente.
        """
        row = self._db.get(AuditRunRow, audit_id)
        if row is None:
            raise NotFoundError(f"audit:{audit_id}")
        self._import(row.import_id, permission)
        return row

    @staticmethod
    def result(row: AuditRunRow) -> AuditResult:
        """Résultat revalidé d'un audit terminé.

        Raises:
            ValidationError: l'audit n'a pas (encore) produit de résultat.
        """
        if row.status != "succeeded" or row.result is None:
            raise ValidationError("Aucun résultat disponible pour cet audit.")
        return AuditResult.model_validate(row.result)

    def report(self, audit_id: int, report_format: ReportFormat) -> ReportFile:
        """Rapport d'un audit au format demandé (export journalisé).

        Raises:
            NotFoundError: audit invisible.
            PermissionDeniedError: export de rapport non autorisé.
            ValidationError: audit sans résultat.
        """
        row = self.get(audit_id, Permission.REPORT_EXPORT)
        info = ReportInfo(
            title=REPORT_TITLE,
            source_name=row.config_import.filename,
            generated_at=self._clock.now(),
            generated_by=self._ctx.username,
        )
        report = render_report(self.result(row), info, report_format)
        self._audit("audit.report.exported", row, {"format": report_format.value})
        return ReportFile(report.content, f"audit-{row.id}.{report.extension}", report.media_type)

    def _audit(self, action: str, row: AuditRunRow, details: dict[str, Any]) -> None:
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._ctx.username,
            action=action,
            target=f"audit:{row.id}",
            details={
                "perimeter": row.config_import.perimeter.path,
                "import": row.import_id,
                **details,
            },
        )
