"""Rapport d'audit au format Word, par ``python-docx``.

Seul le modèle livré avec la bibliothèque est ouvert, jamais un document reçu. Aucun lien, champ
externe ni macro n'est écrit.
"""

from __future__ import annotations

import io
from datetime import UTC
from typing import Any, Final

from docx import Document
from docx.document import Document as WordDocument
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor
from docx.table import _Cell
from docx.text.paragraph import Paragraph as WordParagraph

from fwaudit.audit.rules import Severity
from fwaudit.reports.content import Block, Bullets, Heading, Paragraph, Table, Tone, report_blocks
from fwaudit.reports.view import ReportData, clean

ACCENT: Final = RGBColor(0x1F, 0x4E, 0x8C)
COLORS: Final = {
    Severity.CRITICAL: RGBColor(0x7F, 0x1D, 0x1D),
    Severity.HIGH: RGBColor(0xB9, 0x1C, 0x1C),
    Severity.MEDIUM: RGBColor(0x99, 0x45, 0x05),
    Severity.LOW: RGBColor(0x1D, 0x4E, 0xD8),
    Severity.INFO: RGBColor(0x4B, 0x55, 0x63),
}
HEADER_FILL: Final = "E8EDF5"
CELL_SIZE: Final = Pt(8.5)
TEXT_WIDTH: Final = Mm(174)


def _setup(data: ReportData) -> WordDocument:
    """Document vide : A4, français, polices et propriétés."""
    document = Document()
    section = document.sections[0]
    section.page_width, section.page_height = Mm(210), Mm(297)
    section.left_margin = section.right_margin = Mm(18)
    section.top_margin = section.bottom_margin = Mm(18)
    for name in ("Normal", "Title", "Heading 1", "Heading 2", "Heading 3"):
        style = document.styles[name]
        fonts = style.element.get_or_add_rPr().get_or_add_rFonts()
        for key in list(fonts.attrib):
            del fonts.attrib[key]
        for key in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            fonts.set(qn(key), "Calibri")
        if name != "Normal":
            style.font.color.rgb = ACCENT
    document.styles["Normal"].font.size = Pt(10)
    for lang in document.styles.element.iter(qn("w:lang")):
        lang.set(qn("w:val"), "fr-FR")
    info = data.info
    properties = document.core_properties
    properties.title = clean(f"{info.title} — {info.project}")[:255]
    properties.author = properties.last_modified_by = "fwaudit"
    properties.comments = ""
    properties.language = "fr-FR"
    properties.created = properties.modified = info.generated_at.astimezone(UTC)
    footer = section.footer.paragraphs[0]
    footer.add_run(properties.title + " — page ")
    _field(footer, "PAGE")
    footer.add_run(" / ")
    _field(footer, "NUMPAGES")
    return document


def _field(paragraph: WordParagraph, code: str) -> None:
    """Champ calculé par Word (numéro de page)."""
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), code)
    parent: Any = paragraph._p
    parent.append(field)


def _property(cell: _Cell, tag: str, **values: str) -> None:
    element = OxmlElement(tag)
    for key, value in values.items():
        element.set(qn(f"w:{key}"), value)
    properties: Any = cell._tc.get_or_add_tcPr()
    properties.append(element)


def _fill(cell: _Cell, text: str, *, bold: bool = False, color: RGBColor | None = None) -> None:
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = Pt(0)
    run = paragraph.add_run(text)
    run.font.size = CELL_SIZE
    run.bold = bold or None
    if color is not None:
        run.font.color.rgb = color


def _table(document: WordDocument, block: Table) -> None:
    table = document.add_table(rows=0, cols=len(block.widths), style="Table Grid")
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    widths = [int(TEXT_WIDTH * part) for part in block.widths]
    for column, width in zip(table.columns, widths, strict=True):
        column.width = width
    if block.headers:
        header = table.add_row()
        repeated = OxmlElement("w:tblHeader")
        header._tr.get_or_add_trPr().append(repeated)
        for cell, text in zip(header.cells, block.headers, strict=True):
            _property(cell, "w:shd", val="clear", color="auto", fill=HEADER_FILL)
            _fill(cell, text, bold=True)
    for index, row in enumerate(block.rows):
        color = COLORS[block.severities[index]] if block.severities else None
        line = table.add_row()
        line._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
        for position, (cell, text) in enumerate(zip(line.cells, row, strict=True)):
            first = position == 0
            strong = first and (color is not None or not block.headers)
            _fill(cell, text, bold=strong, color=color if first else None)
    document.add_paragraph().paragraph_format.space_after = Pt(0)


def _paragraph(document: WordDocument, text: str, tone: Tone) -> None:
    run = document.add_paragraph().add_run(text)
    run.bold = tone is not Tone.NORMAL or None
    if tone is Tone.SCORE:
        run.font.size = Pt(20)
    if tone is Tone.WARNING:
        run.font.color.rgb = COLORS[Severity.MEDIUM]


def _write(document: WordDocument, block: Block, *, page_break: bool) -> None:
    match block:
        case Heading(text, level):
            heading = document.add_heading(text, level)
            heading.paragraph_format.page_break_before = page_break and level == 1
        case Paragraph(text, tone):
            _paragraph(document, text, tone)
        case Bullets(items):
            for item in items:
                document.add_paragraph(item, style="List Bullet")
        case Table():
            _table(document, block)


def word_report(data: ReportData) -> bytes:
    """Rapport Word complet."""
    document = _setup(data)
    document.add_heading(data.info.title, 0)
    parts = 0
    for block in report_blocks(data):
        # La synthèse suit l'identité du rapport sur la première page.
        _write(document, block, page_break=parts > 0)
        parts += isinstance(block, Heading) and block.level == 1
    out = io.BytesIO()
    document.save(out)
    return out.getvalue()
