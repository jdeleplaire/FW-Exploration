"""Rapport d'audit au format PDF."""

from __future__ import annotations

from datetime import UTC
from typing import Final

from fwaudit.audit.rules import Severity
from fwaudit.reports.content import Block, Bullets, Heading, Paragraph, Table, Tone, report_blocks
from fwaudit.reports.pdf import CELL, CELL_HEADER, NORMAL, Cell, Color, PdfBuilder, Style
from fwaudit.reports.view import ReportData, clean

ACCENT: Final[Color] = (0.12, 0.31, 0.55)
COLORS: Final[dict[Severity, Color]] = {
    Severity.CRITICAL: (0.5, 0.11, 0.11),
    Severity.HIGH: (0.73, 0.11, 0.11),
    Severity.MEDIUM: (0.6, 0.27, 0.02),
    Severity.LOW: (0.11, 0.31, 0.85),
    Severity.INFO: (0.29, 0.33, 0.39),
}
HEADINGS: Final = {
    1: Style(17, bold=True, color=ACCENT),
    2: Style(12.5, bold=True, color=ACCENT),
    3: Style(10, bold=True),
}
TONES: Final = {
    Tone.NORMAL: NORMAL,
    Tone.STRONG: Style(bold=True),
    Tone.SCORE: Style(20, bold=True),
    Tone.WARNING: Style(bold=True, color=(0.47, 0.21, 0.06)),
}
REPLACED: Final = (
    "Certains caractères ne peuvent pas être affichés en PDF et sont remplacés par « ? ». Les "
    "rapports Word et Excel les conservent."
)


def _table(pdf: PdfBuilder, table: Table) -> None:
    rows: list[list[Cell]] = []
    for index, row in enumerate(table.rows):
        first = CELL_HEADER if not table.headers else CELL
        if table.severities:
            first = Style(CELL.size, bold=True, color=COLORS[table.severities[index]])
        rows.append([Cell(row[0], first), *(Cell(text) for text in row[1:])])
    pdf.table(table.headers, rows, table.widths)


def _write(pdf: PdfBuilder, block: Block) -> None:
    match block:
        case Heading(text, level):
            if level == 1:
                pdf.part()
                pdf.bookmark(text)
            pdf.heading(text, HEADINGS[level])
        case Paragraph(text, tone):
            pdf.text(text, TONES[tone])
            pdf.space(6)
        case Bullets(items):
            for item in items:
                pdf.bullet(item)
            pdf.space(4)
        case Table():
            _table(pdf, block)


def pdf_report(data: ReportData) -> bytes:
    """Rapport PDF complet."""
    info = data.info
    pdf = PdfBuilder(clean(f"{info.title} — {info.project}"))
    pdf.heading(info.title, Style(22, bold=True, color=ACCENT))
    for index, block in enumerate(report_blocks(data)):
        # L'identité du rapport et la synthèse partagent la première page.
        if isinstance(block, Heading) and block.level == 1 and len(pdf.pages) == 1 and index:
            pdf.bookmark(block.text)
            pdf.heading(block.text, HEADINGS[1])
            continue
        _write(pdf, block)
    if pdf.replaced:
        pdf.text(REPLACED, TONES[Tone.WARNING])
    created = info.generated_at.astimezone(UTC).strftime("D:%Y%m%d%H%M%SZ")
    return pdf.build(created=created)
