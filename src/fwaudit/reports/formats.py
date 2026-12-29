"""Choix du format de rapport : contenu, type MIME et extension de fichier."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from fwaudit.audit.result import AuditResult
from fwaudit.reports.html import html_report
from fwaudit.reports.pdf_report import pdf_report
from fwaudit.reports.tabular import csv_report, json_report
from fwaudit.reports.view import ReportInfo


class ReportFormat(StrEnum):
    """Formats de rapport disponibles."""

    HTML = "html"
    PDF = "pdf"
    CSV = "csv"
    JSON = "json"


@dataclass(frozen=True, slots=True)
class Report:
    """Rapport produit.

    Attributes:
        content: octets du fichier.
        media_type: type MIME.
        extension: extension de fichier, sans point.
    """

    content: bytes
    media_type: str
    extension: str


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


_RENDERERS: dict[ReportFormat, tuple[Callable[[AuditResult, ReportInfo], bytes], str]] = {
    ReportFormat.HTML: (html_report, "text/html; charset=utf-8"),
    ReportFormat.PDF: (pdf_report, "application/pdf"),
    ReportFormat.CSV: (lambda result, _info: csv_report(result), "text/csv; charset=utf-8"),
    ReportFormat.JSON: (lambda result, _info: json_report(result), "application/json"),
}


def render_report(result: AuditResult, info: ReportInfo, report_format: ReportFormat) -> Report:
    """Produit le rapport de ``result`` au format demandé."""
    renderer, media_type = _RENDERERS[report_format]
    return Report(renderer(result, info), media_type, report_format.value)
