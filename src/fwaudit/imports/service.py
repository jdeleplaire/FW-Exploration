"""Service d'import de configurations : dépôt, consultation, export NIR et natif, suppression.

Chaque opération vérifie la permission de l'utilisateur **sur le projet de la ressource**
(défense en profondeur : les routes ne font que relayer) et laisse une trace dans le journal
d'audit. Une ressource hors des projets visibles est signalée « introuvable » plutôt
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

from sqlalchemy import func, select, true
from sqlalchemy.orm import Session

from fwaudit.auth.rbac import Permission, visible_projects
from fwaudit.auth.service import AuthContext
from fwaudit.core.clock import Clock
from fwaudit.core.crypto import SecretBox, seal_blob
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db import audit_log, jobs
from fwaudit.db.models import ConfigImportRow, Project
from fwaudit.editing.document import current_document
from fwaudit.model import from_json
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Stage
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.model.scope import ConfigScope
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.registry import get_renderer
from fwaudit.vendors.paloalto import PANORAMA_PARSER_NAME, TECHSUPPORT_PARSER_NAME

IMPORT_JOB = "config.import"
#: Parseurs dont le NIR ne permet pas de régénérer le fichier natif (console centrale : la
#: politique est recomposée par pare-feu).
NO_NATIVE_EXPORT = frozenset({PANORAMA_PARSER_NAME, TECHSUPPORT_PARSER_NAME})
FILENAME_MAX = 255
DEFAULT_FILENAME = "configuration"


def native_export_available(row: ConfigImportRow) -> bool:
    """Vrai si la configuration native peut être régénérée pour cet import."""
    return row.parser not in NO_NATIVE_EXPORT and row.base_id is None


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
        "levels": len(document.scopes),
        "security_rules": sum(
            len(rb.rules) for c in contexts for rb in c.rulebases if rb.stage is not Stage.DEFAULT
        ),
        "nat_rules": sum(len(rb.rules) for c in contexts for rb in c.nat_rulebases),
        "addresses": sum(len(c.addresses) + len(c.address_groups) for c in contexts),
        "services": sum(len(c.services) + len(c.service_groups) for c in contexts),
        "unparsed": sum(len(c.unparsed) for c in contexts),
        "issues": {severity.value: severities.get(severity.value, 0) for severity in Severity},
    }


@dataclass(frozen=True, slots=True)
class Place:
    """Contexte d'un équipement, tel que les éléments indexés le citent.

    Attributes:
        device_id: identifiant de l'équipement.
        device: nom de l'équipement.
        context_id: identifiant du contexte.
        context: nom du contexte.
    """

    device_id: str
    device: str
    context_id: str
    context: str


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


def visible(db: Session, ctx: AuthContext, permission: Permission) -> list[Project]:
    """Projets sur lesquels ``ctx`` détient ``permission``, par nom."""
    if not ctx.fully_authenticated:
        return []
    allowed = visible_projects(ctx.bindings, permission)
    stmt = select(Project).order_by(Project.name_key)
    if allowed is not None:
        stmt = stmt.where(Project.id.in_(allowed))
    return list(db.scalars(stmt))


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

    def importable_projects(self) -> list[Project]:
        """Projets dans lesquels l'utilisateur peut importer (cible du formulaire)."""
        return visible(self._db, self._ctx, Permission.CONFIG_IMPORT)

    def create(
        self, project_id: int, filename: str | None, data: bytes, box: SecretBox
    ) -> ConfigImportRow:
        """Dépose un fichier : détection du format, chiffrement de l'original, mise en file.

        Raises:
            PermissionDeniedError: import non autorisé sur ce projet.
            ValidationError: fichier vide ou format non reconnu.
        """
        project = self._db.get(Project, project_id)
        if project is None or not self._ctx.can(Permission.CONFIG_VIEW, project.id):
            raise NotFoundError(f"project:{project_id}")
        self._ctx.require(Permission.CONFIG_IMPORT, project.id)
        if not data:
            raise ValidationError("Fichier vide.")
        parser = detect_parser(data)
        digest = hashlib.sha256(data).hexdigest()
        now = self._clock.now()
        row = ConfigImportRow(
            project=project,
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
            project_id=project.id,
            requested_by=self._ctx.user_id,
        )
        row.job_id = job.id
        self._audit("config.import.requested", row, {"sha256": digest, "parser": parser.name})
        return row

    def list_visible(
        self, *, limit: int, offset: int = 0, project_id: int | None = None
    ) -> list[ConfigImportRow]:
        """Imports visibles par l'utilisateur (d'un seul projet au besoin), récents d'abord.

        Une copie de travail se consulte depuis son import : elle n'est pas listée.
        """
        if not self._ctx.fully_authenticated:
            return []
        stmt = (
            select(ConfigImportRow)
            .where(ConfigImportRow.base_id.is_(None))
            .order_by(ConfigImportRow.created_at.desc(), ConfigImportRow.id.desc())
            .limit(limit)
            .offset(offset)
        )
        allowed = visible_projects(self._ctx.bindings, Permission.CONFIG_VIEW)
        if allowed is not None:
            stmt = stmt.where(ConfigImportRow.project_id.in_(allowed))
        if project_id is not None:
            stmt = stmt.where(ConfigImportRow.project_id == project_id)
        return list(self._db.scalars(stmt))

    def latest_ready(self, project_id: int) -> ConfigImportRow | None:
        """Dernière configuration analysée d'un projet visible."""
        if not self._ctx.can(Permission.CONFIG_VIEW, project_id):
            return None
        stmt = (
            select(ConfigImportRow)
            .where(
                ConfigImportRow.project_id == project_id,
                ConfigImportRow.status == "succeeded",
                ConfigImportRow.base_id.is_(None),
            )
            .order_by(ConfigImportRow.created_at.desc(), ConfigImportRow.id.desc())
            .limit(1)
        )
        return self._db.scalar(stmt)

    def get(
        self, import_id: int, permission: Permission = Permission.CONFIG_VIEW
    ) -> ConfigImportRow:
        """Import ``import_id`` si l'utilisateur détient ``permission`` sur son projet.

        Raises:
            NotFoundError: import inexistant ou hors des projets de l'utilisateur.
        """
        row = self._db.get(ConfigImportRow, import_id)
        if row is None or not self._ctx.can(permission, row.project_id):
            raise NotFoundError(f"import:{import_id}")
        return row

    def document(self, row: ConfigImportRow) -> NirDocument:
        """NIR revalidé d'un import réussi, ou d'une copie de travail dans son état actuel.

        Raises:
            ValidationError: l'import n'a pas (encore) produit de NIR.
        """
        return from_json(json.dumps(self._document(row)))

    def _document(self, row: ConfigImportRow) -> dict[str, Any]:
        document = current_document(self._db, row) if row.status == "succeeded" else None
        if document is None:
            raise ValidationError("Aucun NIR disponible pour cet import.")
        return document

    def _structure(self, row: ConfigImportRow, path: str) -> list[dict[str, Any]]:
        """Partie du document d'origine, sans lire tout le document."""
        found = self._db.scalar(
            select(func.json_extract(ConfigImportRow.document, path)).where(
                ConfigImportRow.id == (row.base_id or row.id)
            )
        )
        return json.loads(found) if found else []

    def scopes(self, row: ConfigImportRow) -> tuple[ConfigScope, ...]:
        """Niveaux de configuration d'un import obtenu par :meth:`get`, parents d'abord."""
        return tuple(ConfigScope.model_validate(s) for s in self._structure(row, "$.scopes"))

    def places(self, row: ConfigImportRow) -> list[Place]:
        """Équipements et contextes d'un import obtenu par :meth:`get`, dans l'ordre du fichier."""
        import_id = row.base_id or row.id
        devices = func.json_each(ConfigImportRow.document, "$.devices").table_valued("value")
        contexts = func.json_each(devices.c.value, "$.contexts").table_valued("value")
        stmt = (
            select(
                func.json_extract(devices.c.value, "$.id"),
                func.json_extract(devices.c.value, "$.name"),
                func.json_extract(contexts.c.value, "$.id"),
                func.json_extract(contexts.c.value, "$.name"),
            )
            .select_from(ConfigImportRow)
            .join(devices, true())
            .join(contexts, true())
            .where(ConfigImportRow.id == import_id)
        )
        return [Place(*found) for found in self._db.execute(stmt)]

    def report(self, row: ConfigImportRow) -> ConversionReport:
        """Rapport d'analyse d'un import (vide tant que l'analyse n'a pas abouti)."""
        if row.report is None:
            return ConversionReport()
        return ConversionReport.model_validate(row.report)

    def _exportable(self, import_id: int) -> ConfigImportRow:
        """Import visible dont l'utilisateur peut exporter la configuration."""
        row = self.get(import_id)
        self._ctx.require(Permission.CONFIG_EXPORT, row.project_id)
        return row

    def export_nir(self, import_id: int) -> Export:
        """Export du NIR en JSON canonique (journalisé)."""
        row = self._exportable(import_id)
        document = self._document(row)
        from_json(json.dumps(document))  # garantit un NIR valide avant de l'exporter
        content = json.dumps(document, sort_keys=True, ensure_ascii=False, indent=2)
        self._audit("config.import.export_nir", row, {})
        return Export(content, f"import-{row.id}.nir.json", "application/json")

    def export_native(self, import_id: int) -> tuple[Export, RenderResult]:
        """Configuration native régénérée depuis le NIR (export seulement, jamais poussée)."""
        row = self._exportable(import_id)
        if row.base_id is not None:
            raise ValidationError("Copie de travail : exporter plutôt les commandes.")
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
            details={"project": row.project_id, **details},
        )
