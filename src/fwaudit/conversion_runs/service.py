"""Service des conversions : lancement, consultation, acquittement et exports.

Comme pour les audits, chaque opération vérifie la permission **sur le périmètre de l'import
converti** et laisse une trace dans le journal d'audit ; une conversion hors des périmètres visibles
est signalée « introuvable ». Le calcul a lieu dans le worker (tâche ``conversion.run``).

Une conversion qui porte un point bloquant ne peut être exportée qu'après un acquittement explicite
et motivé (ADR-0004 §8) : la personne, la date et le motif sont conservés et journalisés.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Permission
from fwaudit.auth.service import AuthContext
from fwaudit.conversion.engine import isolate, rule_count, targets_for
from fwaudit.conversion.result import ConversionResult
from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log, jobs
from fwaudit.db.models import ConfigImportRow, ConversionRunRow, User
from fwaudit.imports.service import Export
from fwaudit.model.base import Vendor
from fwaudit.model.document import from_json
from fwaudit.model.policy import Device
from fwaudit.model.report import Severity
from fwaudit.reports.conversion import conversion_report
from fwaudit.reports.formats import ReportFile, ReportFormat
from fwaudit.reports.view import ReportInfo

CONVERSION_JOB = "conversion.run"
REPORT_TITLE = "Rapport de conversion"
MAX_RUNS_LISTED = 50
MAX_REASON = 1000


class ConversionRunService:
    """Opérations sur les conversions, pour un utilisateur donné.

    Args:
        session: session de base de la requête.
        clock: horloge.
        ctx: contexte d'authentification de l'utilisateur.
    """

    def __init__(self, session: Session, clock: Clock, ctx: AuthContext) -> None:
        """Mémorise la session, l'horloge et l'utilisateur."""
        self._db = session
        self._clock = clock
        self._ctx = ctx

    def _import(self, import_id: int, permission: Permission) -> ConfigImportRow:
        row = self._db.get(ConfigImportRow, import_id)
        if row is None or not self._ctx.can(Permission.CONFIG_VIEW, row.perimeter.path):
            raise NotFoundError(f"import:{import_id}")
        self._ctx.require(permission, row.perimeter.path)
        return row

    def can_run(self, config_import: ConfigImportRow) -> bool:
        """Vrai si l'utilisateur peut convertir cet import."""
        return self._ctx.can(Permission.CONVERSION_RUN, config_import.perimeter.path)

    @staticmethod
    def devices(config_import: ConfigImportRow) -> list[Device]:
        """Équipements convertibles d'un import, ceux qui portent des règles d'abord."""
        if config_import.status != "succeeded" or config_import.document is None:
            return []
        document = from_json(json.dumps(config_import.document))
        return sorted(document.devices, key=lambda d: rule_count(d) == 0)

    def create(self, import_id: int, device_id: str, target: str) -> ConversionRunRow:
        """Demande la conversion d'un équipement vers le constructeur ``target``.

        Raises:
            NotFoundError: import invisible.
            PermissionDeniedError: conversion non autorisée sur ce périmètre.
            ValidationError: import sans NIR, équipement inconnu ou cible invalide.
        """
        config_import = self._import(import_id, Permission.CONVERSION_RUN)
        if config_import.status != "succeeded" or config_import.document is None:
            raise ValidationError("Seul un import analysé avec succès peut être converti.")
        document = from_json(json.dumps(config_import.document))
        _, device = isolate(document, device_id)
        if target not in {vendor.value for vendor in targets_for(device)}:
            raise ValidationError("Choisir un constructeur cible différent de l'origine.")
        now = self._clock.now()
        row = ConversionRunRow(
            config_import=config_import,
            requested_by=self._ctx.user_id,
            device_id=device.id,
            device_name=device.name,
            target=Vendor(target).value,
            status="queued",
            created_at=now,
            updated_at=now,
        )
        self._db.add(row)
        self._db.flush()
        job = jobs.enqueue(
            self._db,
            self._clock,
            kind=CONVERSION_JOB,
            params={"conversion_id": row.id},
            perimeter_id=config_import.perimeter_id,
            requested_by=self._ctx.user_id,
        )
        row.job_id = job.id
        self._audit("conversion.run.requested", row, {})
        return row

    def list_for_import(self, import_id: int) -> list[ConversionRunRow]:
        """Conversions d'un import visible, de la plus récente à la plus ancienne."""
        config_import = self._import(import_id, Permission.CONFIG_VIEW)
        stmt = (
            select(ConversionRunRow)
            .where(ConversionRunRow.import_id == config_import.id)
            .order_by(ConversionRunRow.created_at.desc(), ConversionRunRow.id.desc())
            .limit(MAX_RUNS_LISTED)
        )
        return list(self._db.scalars(stmt))

    def get(
        self, conversion_id: int, permission: Permission = Permission.CONFIG_VIEW
    ) -> ConversionRunRow:
        """Conversion ``conversion_id`` si l'utilisateur détient ``permission`` sur son périmètre.

        Raises:
            NotFoundError: conversion inexistante ou hors des périmètres de l'utilisateur.
            PermissionDeniedError: conversion visible mais ``permission`` absente.
        """
        row = self._db.get(ConversionRunRow, conversion_id)
        if row is None:
            raise NotFoundError(f"conversion:{conversion_id}")
        self._import(row.import_id, permission)
        return row

    @staticmethod
    def result(row: ConversionRunRow) -> ConversionResult:
        """Résultat revalidé d'une conversion terminée.

        Raises:
            ValidationError: la conversion n'a pas (encore) produit de résultat.
        """
        if row.status != "succeeded" or row.result is None:
            raise ValidationError("Aucun résultat disponible pour cette conversion.")
        return ConversionResult.model_validate(row.result)

    def acknowledged_by(self, row: ConversionRunRow) -> str | None:
        """Identifiant de la personne qui a acquitté les points bloquants."""
        user = self._db.get(User, row.acknowledged_by) if row.acknowledged_by else None
        return user.username if user is not None else None

    def acknowledge(self, conversion_id: int, reason: str) -> ConversionRunRow:
        """Acquitte les points bloquants d'une conversion, avec un motif.

        Raises:
            NotFoundError: conversion invisible.
            PermissionDeniedError: conversion non autorisée sur ce périmètre.
            ValidationError: motif absent ou trop long, rien à acquitter, ou déjà acquittée.
        """
        row = self.get(conversion_id, Permission.CONVERSION_RUN)
        if row.status != "succeeded" or not self.blocking(row):
            raise ValidationError("Cette conversion n'a aucun point bloquant à acquitter.")
        if row.acknowledged_at is not None:
            raise ValidationError("Les points bloquants sont déjà acquittés.")
        reason = reason.strip()
        if not reason or len(reason) > MAX_REASON:
            raise ValidationError(f"Un motif est obligatoire ({MAX_REASON} caractères au plus).")
        now = self._clock.now()
        row.acknowledged_by = self._ctx.user_id
        row.acknowledged_at = now
        row.acknowledgement = reason
        row.updated_at = now
        # Le motif reste sur la conversion : le journal est lu par des administrateurs qui n'ont pas
        # accès aux configurations.
        details = {"blocking": self.blocking(row)}
        self._audit("conversion.acknowledged", row, details)
        return row

    @staticmethod
    def blocking(row: ConversionRunRow) -> int:
        """Nombre de points bloquants d'une conversion terminée."""
        return int((row.summary or {}).get(Severity.BLOCKING.value, 0))

    def exportable(self, row: ConversionRunRow) -> bool:
        """Vrai si la configuration peut être téléchargée : aucun point bloquant non acquitté."""
        if row.status != "succeeded":
            return False
        return row.acknowledged_at is not None or not self.blocking(row)

    def export(self, conversion_id: int) -> Export:
        """Configuration convertie (export journalisé, jamais envoyée à un équipement).

        Raises:
            NotFoundError: conversion invisible.
            PermissionDeniedError: conversion non autorisée sur ce périmètre.
            ValidationError: conversion sans résultat, ou points bloquants non acquittés.
        """
        row = self.get(conversion_id, Permission.CONVERSION_RUN)
        result = self.result(row)
        if not self.exportable(row):
            raise ValidationError("Acquitter les points bloquants avant d'exporter.")
        self._audit("conversion.exported", row, {"sha256": result.sha256})
        name = f"conversion-{row.id}-{result.filename}"
        return Export(row.output or "", name, result.media_type)

    def report(self, conversion_id: int, report_format: ReportFormat) -> ReportFile:
        """Rapport d'une conversion au format demandé (export journalisé).

        Raises:
            NotFoundError: conversion invisible.
            PermissionDeniedError: export de rapport non autorisé.
            ValidationError: conversion sans résultat.
        """
        row = self.get(conversion_id, Permission.REPORT_EXPORT)
        info = ReportInfo(
            title=REPORT_TITLE,
            source_name=row.config_import.filename,
            generated_at=self._clock.now(),
            generated_by=self._ctx.username,
        )
        report = conversion_report(self.result(row), info, report_format)
        self._audit("conversion.report.exported", row, {"format": report_format.value})
        name = f"conversion-{row.id}.{report.extension}"
        return ReportFile(report.content, name, report.media_type)

    def _audit(self, action: str, row: ConversionRunRow, details: dict[str, Any]) -> None:
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._ctx.username,
            action=action,
            target=f"conversion:{row.id}",
            details={
                "perimeter": row.config_import.perimeter.path,
                "import": row.import_id,
                "device": row.device_id,
                "target": row.target,
                **details,
            },
        )
