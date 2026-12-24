"""Service d'import de configurations : dépôt, consultation, export NIR et natif, suppression.

Chaque opération vérifie la permission de l'utilisateur **sur le périmètre de la ressource**
(défense en profondeur : les routes ne font que relayer) et laisse une trace dans le journal
d'audit. Une ressource hors des périmètres visibles est signalée « introuvable » plutôt
qu'« interdite », pour ne pas révéler son existence.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Permission, visible_perimeters
from fwaudit.auth.service import AuthContext
from fwaudit.core.clock import Clock
from fwaudit.core.crypto import SecretBox, seal_blob
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log, jobs
from fwaudit.db.models import ConfigImportRow, Perimeter
from fwaudit.model import from_json
from fwaudit.model.document import NirDocument
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.registry import get_renderer
from fwaudit.vendors.cisco import FMC_PARSER_NAME
from fwaudit.vendors.paloalto import PANORAMA_PARSER_NAME

IMPORT_JOB = "config.import"
#: Parseurs dont le NIR ne permet pas de régénérer le fichier natif (console centrale : la
#: politique est recomposée par pare-feu, ADR-0015).
NO_NATIVE_EXPORT = frozenset({PANORAMA_PARSER_NAME, FMC_PARSER_NAME})
FILENAME_MAX = 255
DEFAULT_FILENAME = "configuration"


def native_export_available(row: ConfigImportRow) -> bool:
    """Vrai si la configuration native peut être régénérée pour cet import."""
    return row.parser not in NO_NATIVE_EXPORT


def blob_context(sha256: str) -> str:
    """Contexte authentifié du chiffrement de l'original (lie le chiffré à son empreinte)."""
    return f"config-import:{sha256}"


def clean_filename(raw: str | None) -> str:
    """Nom de fichier affichable : sans chemin, sans caractère de contrôle, 255 caractères au plus.

    Le nom n'est qu'une étiquette : il n'est jamais utilisé pour écrire sur le disque.
    """
    name = PureWindowsPath(PurePosixPath(raw or "").name).name
    name = "".join(char for char in name if unicodedata.category(char)[0] != "C").strip()
    return name[:FILENAME_MAX] or DEFAULT_FILENAME


def document_stats(document: NirDocument, report: ConversionReport) -> dict[str, Any]:
    """Synthèse affichée dans les listes : volumétrie du NIR et points par criticité."""
    contexts = list(document.contexts())
    severities = Counter(issue.severity.value for issue in report.issues)
    return {
        "devices": len(document.devices),
        "contexts": len(contexts),
        "security_rules": sum(len(rb.rules) for c in contexts for rb in c.rulebases),
        "nat_rules": sum(len(rb.rules) for c in contexts for rb in c.nat_rulebases),
        "addresses": sum(len(c.addresses) + len(c.address_groups) for c in contexts),
        "services": sum(len(c.services) + len(c.service_groups) for c in contexts),
        "unparsed": sum(len(c.unparsed) for c in contexts),
        "issues": {severity.value: severities.get(severity.value, 0) for severity in Severity},
    }


@dataclass(frozen=True, slots=True)
class Export:
    """Fichier exporté.

    Attributes:
        content: Contenu.
        filename: Nom proposé au téléchargement.
        media_type: Type MIME.
    """

    content: str
    filename: str
    media_type: str


class ImportService:
    """Opérations sur les imports de configurations, pour un utilisateur donné.

    Args:
        session: Session de base de la requête.
        clock: Horloge.
        ctx: Contexte d'authentification de l'utilisateur.
    """

    def __init__(self, session: Session, clock: Clock, ctx: AuthContext) -> None:
        """Mémorise la session, l'horloge et l'utilisateur."""
        self._db = session
        self._clock = clock
        self._ctx = ctx

    def importable_perimeters(self) -> list[Perimeter]:
        """Périmètres dans lesquels l'utilisateur peut importer (cible du formulaire)."""
        return self._perimeters_with(Permission.CONFIG_IMPORT)

    def _perimeters_with(self, permission: Permission) -> list[Perimeter]:
        roots = visible_perimeters(self._ctx.bindings, permission)
        if not roots or not self._ctx.fully_authenticated:
            return []
        stmt = (
            select(Perimeter)
            .where(or_(*(Perimeter.path.startswith(root) for root in roots)))
            .order_by(Perimeter.path)
        )
        return list(self._db.scalars(stmt))

    def create(
        self, perimeter_id: int, filename: str | None, data: bytes, box: SecretBox
    ) -> ConfigImportRow:
        """Dépose un fichier : détection du format, chiffrement de l'original, mise en file.

        Raises:
            PermissionDeniedError: import non autorisé sur ce périmètre.
            ValidationError: périmètre inconnu, fichier vide ou format non reconnu.
        """
        perimeter = self._db.get(Perimeter, perimeter_id)
        if perimeter is None:
            raise ValidationError("Périmètre inconnu.")
        self._ctx.require(Permission.CONFIG_IMPORT, perimeter.path)
        if not data:
            raise ValidationError("Fichier vide.")
        parser = detect_parser(data)
        digest = hashlib.sha256(data).hexdigest()
        now = self._clock.now()
        row = ConfigImportRow(
            perimeter=perimeter,
            uploaded_by=self._ctx.user_id,
            filename=clean_filename(filename),
            sha256=digest,
            size=len(data),
            original=seal_blob(box, data, context=blob_context(digest)),
            status="queued",
            parser=parser.name,
            created_at=now,
            updated_at=now,
        )
        self._db.add(row)
        self._db.flush()
        job = jobs.enqueue(
            self._db,
            self._clock,
            kind=IMPORT_JOB,
            params={"import_id": row.id},
            perimeter_id=perimeter.id,
            requested_by=self._ctx.user_id,
        )
        row.job_id = job.id
        self._audit("config.import.requested", row, {"sha256": digest, "parser": parser.name})
        return row

    def list_visible(self, *, limit: int, offset: int = 0) -> list[ConfigImportRow]:
        """Imports des périmètres visibles par l'utilisateur, du plus récent au plus ancien."""
        roots = visible_perimeters(self._ctx.bindings, Permission.CONFIG_VIEW)
        if not roots or not self._ctx.fully_authenticated:
            return []
        stmt = (
            select(ConfigImportRow)
            .join(Perimeter)
            .where(or_(*(Perimeter.path.startswith(root) for root in roots)))
            .order_by(ConfigImportRow.created_at.desc(), ConfigImportRow.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._db.scalars(stmt))

    def get(
        self, import_id: int, permission: Permission = Permission.CONFIG_VIEW
    ) -> ConfigImportRow:
        """Import ``import_id`` si l'utilisateur détient ``permission`` sur son périmètre.

        Raises:
            NotFoundError: import inexistant ou hors des périmètres de l'utilisateur.
        """
        row = self._db.get(ConfigImportRow, import_id)
        if row is None or not self._ctx.can(permission, row.perimeter.path):
            raise NotFoundError(f"import:{import_id}")
        return row

    def document(self, row: ConfigImportRow) -> NirDocument:
        """NIR revalidé d'un import réussi.

        Raises:
            ValidationError: l'import n'a pas (encore) produit de NIR.
        """
        if row.status != "succeeded" or row.document is None:
            raise ValidationError("Aucun NIR disponible pour cet import.")
        return from_json(json.dumps(row.document))

    def report(self, row: ConfigImportRow) -> ConversionReport:
        """Rapport d'analyse d'un import (vide tant que l'analyse n'a pas abouti)."""
        if row.report is None:
            return ConversionReport()
        return ConversionReport.model_validate(row.report)

    def export_nir(self, import_id: int) -> Export:
        """Export du NIR en JSON canonique (journalisé)."""
        row = self.get(import_id)
        content = json.dumps(row.document, sort_keys=True, ensure_ascii=False, indent=2)
        self.document(row)  # garantit un NIR présent et valide avant de l'exporter
        self._audit("config.import.export_nir", row, {})
        return Export(content, f"import-{row.id}.nir.json", "application/json")

    def export_native(self, import_id: int) -> tuple[Export, RenderResult]:
        """Configuration native régénérée depuis le NIR (export seulement, jamais poussée)."""
        row = self.get(import_id)
        document = self.document(row)
        vendors = {device.vendor for device in document.devices} or {document.meta.detected_vendor}
        if len(vendors) != 1:
            raise ValidationError("Document multi-constructeurs : export natif impossible.")
        result = get_renderer(vendors.pop()).render(document)
        self._audit("config.import.export_native", row, {"renderer": result.filename})
        return Export(result.text, f"import-{row.id}-{result.filename}", result.media_type), result

    def delete(self, import_id: int) -> None:
        """Supprime un import, original chiffré compris.

        Raises:
            NotFoundError: import invisible ou suppression non autorisée.
        """
        row = self.get(import_id, Permission.CONFIG_DELETE)
        self._audit("config.import.deleted", row, {"sha256": row.sha256})
        self._db.delete(row)
        self._db.flush()

    def _audit(self, action: str, row: ConfigImportRow, details: dict[str, Any]) -> None:
        audit_log.append_event(
            self._db,
            self._clock,
            actor=self._ctx.username,
            action=action,
            target=f"import:{row.id}",
            details={"perimeter": row.perimeter.path, **details},
        )
