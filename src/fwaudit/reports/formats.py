"""Choix du format de rapport : contenu, type MIME et extension de fichier."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from threading import Lock

from fwaudit.reports.excel import excel_report
from fwaudit.reports.html import html_report
from fwaudit.reports.pdf_report import pdf_report
from fwaudit.reports.tabular import csv_report, json_report
from fwaudit.reports.view import ReportData
from fwaudit.reports.word import word_report


class ReportFormat(StrEnum):
    """Formats de rapport disponibles."""

    PDF = "pdf"
    DOCX = "docx"
    XLSX = "xlsx"
    CSV = "csv"
    HTML = "html"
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


_OFFICE = "application/vnd.openxmlformats-officedocument."
_ONE_AT_A_TIME = Lock()
_RENDERERS: dict[ReportFormat, tuple[Callable[[ReportData], bytes], str]] = {
    ReportFormat.PDF: (pdf_report, "application/pdf"),
    ReportFormat.DOCX: (word_report, _OFFICE + "wordprocessingml.document"),
    ReportFormat.XLSX: (excel_report, _OFFICE + "spreadsheetml.sheet"),
    ReportFormat.CSV: (csv_report, "text/csv; charset=utf-8"),
    ReportFormat.HTML: (html_report, "text/html; charset=utf-8"),
    ReportFormat.JSON: (json_report, "application/json"),
}


def render_report(data: ReportData, report_format: ReportFormat) -> Report:
    """Produit le rapport au format demandé.

    Un seul rapport est produit à la fois : la mémoire utilisée reste bornée. L'appelant ne doit pas
    garder de transaction ouverte.
    """
    renderer, media_type = _RENDERERS[report_format]
    with _ONE_AT_A_TIME:
        return Report(renderer(data), media_type, report_format.value)
