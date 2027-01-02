"""Plan d'action Excel, par ``xlsxwriter``, entièrement en mémoire.

Chaque texte est écrit par ``write_string`` : aucune cellule n'est une formule ni un lien, quel que
soit son premier caractère.
"""

from __future__ import annotations

import io
from datetime import UTC
from itertools import islice
from typing import Any, Final

from xlsxwriter import Workbook  # type: ignore[import-untyped]

from fwaudit.audit.levels import LevelScores, level_name
from fwaudit.audit.result import Status
from fwaudit.audit.rules import Severity
from fwaudit.reports.plan import COLUMNS, plan_rows
from fwaudit.reports.view import (
    SEVERITY_LABELS,
    ReportData,
    ReportView,
    build_view,
    clean,
    control_reference,
    timestamp,
)

#: Lignes de données d'une feuille : la limite du format, moins l'en-tête.
ROWS_MAX: Final = 1_048_575
#: Longueur d'une cellule : la limite du format.
CELL_MAX: Final = 32_767
TRUNCATED: Final = "… [tronqué]"
COLORS: Final = {
    Severity.CRITICAL: "#7F1D1D",
    Severity.HIGH: "#B91C1C",
    Severity.MEDIUM: "#994505",
    Severity.LOW: "#1D4ED8",
    Severity.INFO: "#4B5563",
}
CONTROL_COLUMNS: Final = (
    ("Gravité", 11),
    ("Contrôle", 16),
    ("Titre", 52),
    ("Résultat", 28),
    ("Examinés", 11),
    ("Non conformes", 15),
    ("Sous exception", 15),
    ("Indéterminés", 14),
    ("Référence", 60),
)
LEVEL_COLUMNS: Final = (
    ("Niveau", 40),
    ("Hérite de", 48),
    ("Score propre sur 100", 22),
    ("Score avec héritage sur 100", 28),
    ("Constats propres", 18),
    ("Constats hérités", 18),
)
FIREWALL_COLUMNS: Final = (
    ("Équipement", 40),
    ("Compté dans la moyenne", 26),
    ("Score sur 100", 16),
    ("Constats", 12),
)


class _Book:
    """Classeur et ses formats."""

    def __init__(self, out: io.BytesIO, data: ReportData) -> None:
        self.book: Any = Workbook(out, {"in_memory": True, "strings_to_formulas": False})
        self.book.set_properties(
            {
                "title": clean(f"{data.info.title} — {data.info.project}")[:255],
                "author": "fwaudit",
                "created": data.info.generated_at.astimezone(UTC).replace(tzinfo=None),
            }
        )
        base = {"valign": "top", "text_wrap": True}
        self.text = self.book.add_format(base)
        self.bold = self.book.add_format({**base, "bold": True})
        self.header = self.book.add_format({**base, "bold": True, "bg_color": "#E8EDF5"})
        self.severities = {
            SEVERITY_LABELS[severity]: self.book.add_format({**base, "bold": True, "color": color})
            for severity, color in COLORS.items()
        }

    def sheet(self, name: str, columns: tuple[tuple[str, int], ...]) -> Any:
        """Feuille avec en-tête figé et largeurs de colonnes."""
        sheet = self.book.add_worksheet(name)
        sheet.freeze_panes(1, 0)
        sheet.set_landscape()
        sheet.set_paper(9)
        sheet.fit_to_pages(1, 0)
        sheet.repeat_rows(0)
        for index, (title, width) in enumerate(columns):
            sheet.set_column(index, index, width)
            sheet.write_string(0, index, title, self.header)
        return sheet


def _cell(text: str) -> str:
    return text if len(text) <= CELL_MAX else text[: CELL_MAX - len(TRUNCATED)] + TRUNCATED


def _summary(book: _Book, view: ReportView, *, truncated: bool) -> None:
    sheet = book.book.add_worksheet("Synthèse")
    sheet.fit_to_pages(1, 0)
    sheet.set_column(0, 0, 34)
    sheet.set_column(1, 1, 80)
    info, score = view.data.info, view.score
    rows: list[tuple[str, str | int]] = [
        ("Projet", info.project),
        ("Configuration auditée", f"{info.source_name} {info.reference}".strip()),
        ("Analysée le", timestamp(view.data.result.evaluated_at)),
        ("Rapport produit le", f"{timestamp(info.generated_at)} par {info.generated_by}"),
        ("Score sur 100", "non calculable" if score.value is None else score.value),
        ("Contrôles conformes", score.counts[Status.COMPLIANT]),
        ("Contrôles non conformes", score.counts[Status.NON_COMPLIANT]),
        ("Contrôles indéterminés", score.counts[Status.UNDETERMINED]),
        ("Contrôles sous exception", score.exceptions),
        ("Contrôles non applicables", score.counts[Status.NOT_APPLICABLE]),
    ]
    if view.levels is not None:
        average = view.levels.average
        rows.append(
            ("Score moyen des pare-feu sur 100", "non calculable" if average is None else average)
        )
    if info.working_copy:
        rows.append(
            ("Attention", "Analyse d'une copie de travail, non de l'équipement en service.")
        )
    if info.stale:
        rows.append(("Attention", "Copie modifiée depuis l'analyse : relancer l'analyse."))
    if truncated:
        rows.append(("Attention", f"Plan limité à {ROWS_MAX} lignes : voir le CSV."))
    for index, (label, value) in enumerate(rows):
        sheet.write_string(index, 0, label, book.bold)
        if isinstance(value, int):
            sheet.write_number(index, 1, value, book.book.add_format({"align": "left"}))
        else:
            sheet.write_string(index, 1, _cell(clean(value)), book.text)


def _plan(book: _Book, data: ReportData) -> None:
    sheet = book.sheet("Plan d'action", COLUMNS)
    last = 0
    for last, row in enumerate(islice(plan_rows(data), ROWS_MAX), start=1):
        sheet.write_string(last, 0, row[0], book.severities[row[0]])
        for column, text in enumerate(row[1:], start=1):
            if text:
                sheet.write_string(last, column, _cell(text), book.text)
            else:
                sheet.write_blank(last, column, None, book.text)
    sheet.autofilter(0, 0, last, len(COLUMNS) - 1)


def _controls(book: _Book, view: ReportView) -> None:
    sheet = book.sheet("Contrôles", CONTROL_COLUMNS)
    for index, item in enumerate(view.controls, start=1):
        control = item.control
        severity = SEVERITY_LABELS[control.severity]
        sheet.write_string(index, 0, severity, book.severities[severity])
        sheet.write_string(index, 1, control.rule_id, book.text)
        sheet.write_string(index, 2, clean(control.title), book.text)
        sheet.write_string(index, 3, item.status_label, book.text)
        counts = (control.examined, len(item.failed), item.excepted, len(item.doubtful))
        for column, count in enumerate(counts, start=4):
            sheet.write_number(index, column, count, book.text)
        sheet.write_string(index, 8, clean(control_reference(control)), book.text)
    sheet.autofilter(0, 0, len(view.controls), len(CONTROL_COLUMNS) - 1)


def _levels(book: _Book, levels: LevelScores) -> None:
    """Scores par niveau, puis par équipement ; une case vide : non calculable."""
    sheet = book.sheet("Niveaux", LEVEL_COLUMNS)
    for index, level in enumerate(levels.levels, start=1):
        sheet.write_string(index, 0, clean(level_name(level.scope.ref)), book.text)
        inherited = ", ".join(level_name(ref) for ref in level.scope.inherits)
        sheet.write_string(index, 1, _cell(clean(inherited)), book.text)
        if not level.audited:
            sheet.write_string(index, 2, "Aucun pare-feu : non audité", book.text)
            continue
        counts = (level.own.value, level.total.value, level.own_findings, level.inherited_findings)
        for column, count in enumerate(counts, start=2):
            if count is not None:
                sheet.write_number(index, column, count, book.text)
    sheet = book.sheet("Pare-feu", FIREWALL_COLUMNS)
    for index, item in enumerate(levels.firewalls, start=1):
        sheet.write_string(index, 0, clean(item.firewall.name), book.text)
        sheet.write_string(index, 1, "non" if item.firewall.console else "oui", book.text)
        if item.score.value is not None:
            sheet.write_number(index, 2, item.score.value, book.text)
        sheet.write_number(index, 3, item.findings, book.text)


def excel_report(data: ReportData) -> bytes:
    """Classeur : synthèse, plan d'action, contrôles, et scores par niveau de Panorama."""
    out = io.BytesIO()
    book = _Book(out, data)
    view = build_view(data)
    _summary(book, view, truncated=len(data.result.findings) > ROWS_MAX)
    _plan(book, data)
    _controls(book, view)
    if view.levels is not None:
        _levels(book, view.levels)
    book.book.close()
    return out.getvalue()
