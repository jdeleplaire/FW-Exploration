"""Service des audits : lancement, consultation et export des rapports d'un import.

Comme pour les imports, chaque opération vérifie la permission **sur le projet de l'import
audité** et laisse une trace dans le journal d'audit ; un audit hors des projets visibles est
signalé « introuvable ». L'évaluation elle-même a lieu dans le worker (tâche ``audit.run``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.audit.levels import LevelScores
from fwaudit.audit.loader import PackError, load_packs
from fwaudit.audit.result import AuditResult, Status
from fwaudit.audit.rules import PackManifest, Severity
from fwaudit.audit_runs.findings import (
    FindingStore,
    TrackedFinding,
    Tracking,
    excepted,
    load,
    scores_by_level,
)
from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log, jobs
from fwaudit.db.models import AuditRunRow, ConfigImportRow, FindingRow, FindingTrackingRow
from fwaudit.reports.formats import ReportFormat
from fwaudit.reports.view import FollowUp, ReportData, ReportInfo

AUDIT_JOB = "audit.run"
REPORT_TITLE = "Rapport d'audit"
TRACKING_LABELS = {
    Tracking.TODO: "À traiter",
    Tracking.IN_PROGRESS: "En cours",
    Tracking.FIXED: "Corrigé",
    Tracking.EXCEPTION: "Exception",
}
MAX_RUNS_LISTED = 50
OUTDATED = "Analyse faite par une version antérieure de l'application : relancer l'analyse."


def available_packs(rules_dir: Path) -> list[PackManifest]:
    """Manifestes des packs installés.

    Raises:
        PackError: répertoire absent ou pack invalide (erreur d'installation).
    """
    return [pack.manifest for pack in load_packs(rules_dir)]


@dataclass(frozen=True, slots=True)
class TrackingEntry:
    """Suivi saisi pour un constat.

    Attributes:
        status: suivi.
        comment: commentaire libre.
        justification: raison d'une exception.
        until: dernier jour de validité d'une exception.
    """

    status: Tracking
    comment: str = ""
    justification: str = ""
    until: date | None = None

    def check(self, today: date) -> None:
        """Vérifie qu'une exception est justifiée et bornée dans le temps.

        Raises:
            ValidationError: justification absente, ou date absente ou passée.
        """
        if self.status is not Tracking.EXCEPTION:
            return
        if not self.justification.strip():
            raise ValidationError("Une exception exige une justification.")
        if self.until is None or self.until <= today:
            raise ValidationError("Une exception exige une date de fin à venir.")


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
        if row is None or not self._ctx.can(Permission.CONFIG_VIEW, row.project_id):
            raise NotFoundError(f"import:{import_id}")
        self._ctx.require(permission, row.project_id)
        return row

    def can_run(self, config_import: ConfigImportRow) -> bool:
        """Vrai si l'utilisateur peut auditer cet import."""
        return self._ctx.can(Permission.AUDIT_RUN, config_import.project_id)

    def create(self, import_id: int, packs: Iterable[str] | None = None) -> AuditRunRow:
        """Demande l'audit d'un import réussi par les packs choisis (tous par défaut).

        Raises:
            NotFoundError: import invisible.
            PermissionDeniedError: audit non autorisé sur ce projet.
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
            project_id=config_import.project_id,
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
        """Audit ``audit_id`` si l'utilisateur détient ``permission`` sur son projet.

        Raises:
            NotFoundError: audit inexistant ou hors des projets de l'utilisateur.
            PermissionDeniedError: audit visible mais ``permission`` absente.
        """
        row = self._db.get(AuditRunRow, audit_id)
        if row is None:
            raise NotFoundError(f"audit:{audit_id}")
        self._import(row.import_id, permission)
        return row

    def result(self, row: AuditRunRow) -> AuditResult:
        """Résultat revalidé d'un audit terminé, constats compris.

        Raises:
            ValidationError: pas (encore) de résultat, ou résultat d'une version antérieure.
        """
        return AuditResult.model_validate(load(self._db, self._complete(row)))

    def overview(self, row: AuditRunRow) -> AuditResult:
        """Résultat sans ses constats, lus page par page avec :meth:`findings`.

        Raises:
            ValidationError: pas (encore) de résultat, ou résultat d'une version antérieure.
        """
        return AuditResult.model_validate({**(self._complete(row).result or {}), "findings": []})

    @staticmethod
    def outdated(row: AuditRunRow) -> bool:
        """Vrai pour une analyse faite par une version antérieure du moteur, à relancer."""
        return row.status == "succeeded" and row.controls is None

    def _complete(self, row: AuditRunRow) -> AuditRunRow:
        if self.outdated(row):
            raise ValidationError(OUTDATED)
        if row.status != "succeeded" or row.result is None:
            raise ValidationError("Aucun résultat disponible pour cet audit.")
        return row

    # --- Constats et suivi ------------------------------------------------------------------

    def findings(self, row: AuditRunRow) -> FindingStore:
        """Constats d'une analyse obtenue par :meth:`get`."""
        return FindingStore(self._db, row, self._clock.now().date())

    def exceptions(self, row: AuditRunRow) -> dict[str, int]:
        """Constats couverts par une exception valide, par contrôle."""
        found = excepted(self._db, [row.id], self._clock.now().date())
        return {rule: count for (_run, rule), count in found.items()}

    def levels(self, row: AuditRunRow, weighting: Mapping[Severity, int]) -> LevelScores | None:
        """Scores par niveau de Panorama d'une analyse obtenue par :meth:`get`.

        Returns:
            ``None`` pour un pare-feu seul, ou une analyse antérieure aux niveaux.
        """
        return scores_by_level(self._db, row, self._clock.now().date(), weighting)

    def latest(self, import_id: int) -> AuditRunRow | None:
        """Dernière analyse réussie d'un import visible, faite par ce moteur."""
        config_import = self._import(import_id, Permission.CONFIG_VIEW)
        return self._db.scalar(
            select(AuditRunRow)
            .where(
                AuditRunRow.import_id == config_import.id,
                AuditRunRow.status == "succeeded",
                AuditRunRow.controls.is_not(None),
            )
            .order_by(AuditRunRow.id.desc())
            .limit(1)
        )

    def finding(self, audit_id: int, finding_id: int) -> tuple[AuditRunRow, TrackedFinding]:
        """Constat d'une analyse visible.

        Raises:
            NotFoundError: analyse ou constat invisible.
        """
        row = self.get(audit_id)
        found = self.findings(row).get(finding_id)
        if found is None:
            raise NotFoundError(f"finding:{finding_id}")
        return row, found

    def track(self, audit_id: int, finding_id: int, entry: TrackingEntry) -> None:
        """Enregistre le suivi d'un constat.

        Raises:
            NotFoundError: analyse ou constat invisible.
            PermissionDeniedError: suivi non autorisé sur ce projet.
            ValidationError: exception sans justification ou sans date de fin à venir.
        """
        run = self.get(audit_id, Permission.AUDIT_RUN)
        _run, found = self.finding(audit_id, finding_id)
        entry.check(self._clock.now().date())
        target = found.entry or self._new_entry(run, found.row)
        target.status = entry.status.value
        target.comment = entry.comment.strip()
        target.justification = entry.justification.strip()
        target.exception_until = entry.until if entry.status is Tracking.EXCEPTION else None
        target.updated_by = self._ctx.user_id
        target.updated_at = self._clock.now()
        self._db.flush()
        # Ni commentaire ni justification au journal : texte libre, consultable sur le constat.
        self._audit(
            "audit.finding.tracked",
            run,
            {
                "rule": target.rule_id,
                "element": target.element_id,
                "status": target.status,
                "until": target.exception_until.isoformat() if target.exception_until else None,
            },
        )

    def _new_entry(self, run: AuditRunRow, finding: FindingRow) -> FindingTrackingRow:
        entry = FindingTrackingRow(
            project_id=run.config_import.project_id,
            rule_id=finding.rule_id,
            element_id=finding.tracking_id,
        )
        self._db.add(entry)
        return entry

    def mark_fixed(self, audit_id: int, rule_id: str, element_ids: Sequence[str]) -> None:
        """Passe à « corrigé » les constats d'un contrôle sur des règles qui viennent de l'être.

        Commentaires et justifications sont conservés.

        Raises:
            NotFoundError: analyse invisible.
            PermissionDeniedError: suivi non autorisé sur ce projet.
        """
        run = self.get(audit_id, Permission.AUDIT_RUN)
        rows = self._db.scalars(
            select(FindingRow).where(
                FindingRow.run_id == run.id,
                FindingRow.rule_id == rule_id,
                FindingRow.status == Status.NON_COMPLIANT.value,
                FindingRow.element_id.in_(element_ids),
            )
        )
        findings = {row.tracking_id: row for row in rows}
        known = self._db.scalars(
            select(FindingTrackingRow).where(
                FindingTrackingRow.project_id == run.config_import.project_id,
                FindingTrackingRow.rule_id == rule_id,
                FindingTrackingRow.element_id.in_(findings),
            )
        )
        entries = {entry.element_id: entry for entry in known}
        for tracking_id, row in findings.items():
            entry = entries.get(tracking_id) or self._new_entry(run, row)
            entry.status = Tracking.FIXED.value
            entry.comment = entry.comment or ""
            entry.justification = entry.justification or ""
            entry.exception_until = None
            entry.updated_by = self._ctx.user_id
            entry.updated_at = self._clock.now()
        self._db.flush()
        self._audit("audit.finding.fixed", run, {"rule": rule_id, "findings": len(findings)})

    def report(
        self, audit_id: int, report_format: ReportFormat, weighting: Mapping[Severity, int]
    ) -> ReportData:
        """Données du rapport d'un audit, suivi du jour compris (export journalisé).

        La mise en forme, plus longue, se fait après la transaction : voir
        :func:`~fwaudit.reports.formats.render_report`.

        Raises:
            NotFoundError: audit invisible.
            PermissionDeniedError: export de rapport non autorisé.
            ValidationError: audit sans résultat.
        """
        row = self.get(audit_id, Permission.REPORT_EXPORT)
        config_import = row.config_import
        copy = config_import.base_id is not None
        number = config_import.base_id or config_import.id
        info = ReportInfo(
            title=REPORT_TITLE,
            project=config_import.project.name,
            source_name=config_import.filename,
            generated_at=self._clock.now(),
            generated_by=self._ctx.username,
            reference=f"(configuration n° {number}, analyse n° {row.id})",
            working_copy=copy,
            stale=config_import.revision != row.revision,
        )
        data = ReportData(info, self.result(row), weighting, self._follow_ups(row))
        self._audit("audit.report.exported", row, {"format": report_format.value})
        return data

    def _follow_ups(self, row: AuditRunRow) -> dict[tuple[str, str], FollowUp]:
        """Suivi du projet, par contrôle et élément."""
        today = self._clock.now().date()
        entries = self._db.scalars(
            select(FindingTrackingRow).where(
                FindingTrackingRow.project_id == row.config_import.project_id
            )
        )
        found: dict[tuple[str, str], FollowUp] = {}
        for entry in entries:
            status, until = Tracking(entry.status), entry.exception_until
            exception = status is Tracking.EXCEPTION
            excepted = exception and until is not None and until >= today
            expired = exception and not excepted
            found[entry.rule_id, entry.element_id] = FollowUp(
                TRACKING_LABELS[Tracking.TODO if expired else status],
                entry.comment,
                entry.justification if exception else "",
                until,
                excepted,
                expired,
            )
        return found

    def _audit(self, action: str, row: AuditRunRow, details: dict[str, Any]) -> None:
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._ctx.username,
            action=action,
            target=f"audit:{row.id}",
            details={
                "project": row.config_import.project_id,
                "import": row.import_id,
                **details,
            },
        )
