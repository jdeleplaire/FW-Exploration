"""Rapport de conversion en HTML, PDF, CSV et JSON (ADR-0020).

Contenu commun : synthèse, points à reprendre par criticité, puis comparaison règle à règle. Les
libellés servent aussi à la page de comparaison de l'interface.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Callable, Iterator
from datetime import UTC
from typing import Final

from fwaudit.conversion.result import ConversionResult, RuleComparison, RuleView, Status
from fwaudit.model.base import Vendor
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.reports.formats import Report, ReportFormat
from fwaudit.reports.html import ENVIRONMENT
from fwaudit.reports.pdf import Color, PdfBuilder, Style
from fwaudit.reports.tabular import neutralize
from fwaudit.reports.view import ReportInfo, timestamp

VENDOR_LABELS: Final[dict[Vendor, str]] = {
    Vendor.PALOALTO: "Palo Alto PAN-OS",
    Vendor.FORTINET: "Fortinet FortiOS",
    Vendor.CHECKPOINT: "Check Point",
    Vendor.CISCO: "Cisco ASA",
    Vendor.JUNIPER: "Juniper SRX",
}
STATUS_LABELS: Final[dict[Status, str]] = {
    Status.IDENTICAL: "identique",
    Status.MODIFIED: "modifiée",
    Status.RESTRICTED: "plus restreinte",
    Status.UNVERIFIED: "à vérifier",
    Status.WIDENED: "élargie",
    Status.DISABLED: "inactive",
    Status.MISSING: "absente",
    Status.ADDED: "ajoutée",
}
SEVERITY_LABELS: Final[dict[Severity, str]] = {
    Severity.BLOCKING: "Bloquant",
    Severity.LOSS: "Perte",
    Severity.WARNING: "Avertissement",
    Severity.INFO: "Information",
}
OPENS: Final = "peut ouvrir du trafic"
COLORS: Final[dict[Severity, Color]] = {
    Severity.BLOCKING: (0.73, 0.11, 0.11),
    Severity.LOSS: (0.71, 0.33, 0.04),
    Severity.WARNING: (0.47, 0.21, 0.06),
    Severity.INFO: (0.29, 0.33, 0.39),
}
CSV_COLUMNS: Final = (
    "type",
    "statut",
    "ouvre_du_trafic",
    "contexte",
    "fonction",
    "element",
    "regles_converties",
    "explication",
    "action_proposee",
)
INDENT = 14


def sorted_issues(result: ConversionResult) -> list[ConversionIssue]:
    """Points du rapport, du plus grave au moins grave."""
    ranks = {severity: rank for rank, severity in enumerate(SEVERITY_LABELS)}
    return sorted(result.report.issues, key=lambda issue: ranks[issue.severity])


def rows(result: ConversionResult) -> Iterator[tuple[str, str, RuleComparison]]:
    """Toutes les règles comparées : contexte, nature, comparaison."""
    for context in result.contexts:
        for kind, comparisons in (
            ("Règle de sécurité", context.rules),
            ("Règle NAT", context.nat_rules),
        ):
            for comparison in comparisons:
                yield context.source, kind, comparison


def rule_text(rule: RuleView) -> str:
    """Règle sur une ligne : état, action, critères."""
    state = "" if rule.enabled else "[inactive] "
    cells = " ; ".join(f"{label} = {', '.join(values)}" for label, values in rule.cells)
    return f"{state}{rule.name} : {rule.action} ; {cells}"


# --- Formats --------------------------------------------------------------------------------------


def _html(result: ConversionResult, info: ReportInfo) -> bytes:
    template = ENVIRONMENT.get_template("conversion.html.j2")
    return template.render(
        info=info,
        r=result,
        issues=sorted_issues(result),
        summary=[(s, label, result.summary()[s.value]) for s, label in SEVERITY_LABELS.items()],
        statuses=[(s, STATUS_LABELS[s], n) for s, n in result.statuses().items() if n],
        vendor_labels=VENDOR_LABELS,
        status_labels=STATUS_LABELS,
        severity_labels=SEVERITY_LABELS,
        opens=OPENS,
    ).encode("utf-8")


def _csv(result: ConversionResult, _info: ReportInfo) -> bytes:
    """Points et règles comparées (``;``, UTF-8 avec BOM), cellules neutralisées (CWE-1236)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)

    def write(*cells: str) -> None:
        writer.writerow([neutralize(cell) for cell in cells])

    for issue in sorted_issues(result):
        write(
            "Point du rapport",
            SEVERITY_LABELS[issue.severity],
            "",
            "",
            issue.feature,
            issue.element_id or "",
            "",
            issue.explanation,
            issue.proposed_action or "",
        )
    for context, kind, row in rows(result):
        write(
            kind,
            STATUS_LABELS[row.status],
            "oui" if row.opens else "non",
            context,
            "",
            rule_text(row.source) if row.source else "",
            " | ".join(rule_text(t) for t in row.targets),
            " ; ".join(row.differences),
            "",
        )
    return buffer.getvalue().encode("utf-8-sig")


def _json(result: ConversionResult, _info: ReportInfo) -> bytes:
    """Résultat complet (relisible par ``ConversionResult.model_validate_json``)."""
    return result.model_dump_json(indent=2).encode("utf-8")


def _pdf(result: ConversionResult, info: ReportInfo) -> bytes:
    pdf = PdfBuilder(info.title)
    pdf.text(info.title, Style(16, bold=True))
    source, target = VENDOR_LABELS[result.source_vendor], VENDOR_LABELS[result.target_vendor]
    for label, value in (
        ("Fichier importé", info.source_name),
        ("Équipement", result.device),
        ("Conversion", f"{source} vers {target}"),
        ("Empreinte SHA-256", result.sha256),
        ("Rapport généré", f"{timestamp(info.generated_at)} par {info.generated_by}"),
    ):
        pdf.text(f"{label:<18} {value}")
    pdf.heading("Synthèse")
    for severity, label in SEVERITY_LABELS.items():
        count = result.summary()[severity.value]
        pdf.text(f"{label:<14} {count:>6}", Style(bold=count > 0, color=COLORS[severity]))
    for status, count in result.statuses().items():
        if count:
            pdf.text(f"Règles {STATUS_LABELS[status]:<16} {count:>6}")
    entries = [*_pdf_issues(result), *_pdf_rules(result)]
    for done, draw in enumerate(entries):
        if pdf.full:
            pdf.text(
                f"Rapport PDF tronqué : {len(entries) - done} éléments non affichés. Les rapports "
                "CSV et JSON sont complets.",
                Style(bold=True, color=COLORS[Severity.BLOCKING]),
            )
            break
        draw(pdf)
    return pdf.build(created=info.generated_at.astimezone(UTC).strftime("D:%Y%m%d%H%M%SZ"))


Draw = Callable[[PdfBuilder], None]


def _pdf_issues(result: ConversionResult) -> Iterator[Draw]:
    """Points du rapport, un tracé par point."""
    issues = sorted_issues(result)
    yield lambda pdf: pdf.heading(f"Points à reprendre ({len(issues)})")
    for issue in issues:

        def draw(pdf: PdfBuilder, issue: ConversionIssue = issue) -> None:
            label = SEVERITY_LABELS[issue.severity].upper()
            pdf.text(f"[{label}] {issue.feature}", Style(bold=True, color=COLORS[issue.severity]))
            pdf.text(issue.explanation, indent=INDENT)
            if issue.proposed_action:
                pdf.text(f"Action : {issue.proposed_action}", indent=INDENT)

        yield draw


def _pdf_rules(result: ConversionResult) -> Iterator[Draw]:
    """Règles qui ne sont pas identiques, un tracé par règle."""
    changed = [row for row in rows(result) if row[2].status is not Status.IDENTICAL]
    yield lambda pdf: pdf.heading(f"Règles qui diffèrent de l'original ({len(changed)})")
    for context, kind, row in changed:

        def draw(
            pdf: PdfBuilder, context: str = context, kind: str = kind, row: RuleComparison = row
        ) -> None:
            name = (row.source or row.targets[0]).name
            suffix = f" - {OPENS}" if row.opens else ""
            color = COLORS[Severity.BLOCKING] if row.opens else None
            title = f"{kind} {name} ({context}) : {STATUS_LABELS[row.status]}{suffix}"
            pdf.text(title, Style(bold=True, color=color))
            if row.source:
                pdf.text(f"avant : {rule_text(row.source)}", indent=INDENT, hanging=8)
            for target in row.targets:
                pdf.text(f"après : {rule_text(target)}", indent=INDENT, hanging=8)
            pdf.text(f"écart : {' ; '.join(row.differences)}", indent=INDENT, hanging=8)

        yield draw


_FORMATS: Final[dict[ReportFormat, tuple[Callable[[ConversionResult, ReportInfo], bytes], str]]] = {
    ReportFormat.HTML: (_html, "text/html; charset=utf-8"),
    ReportFormat.PDF: (_pdf, "application/pdf"),
    ReportFormat.CSV: (_csv, "text/csv; charset=utf-8"),
    ReportFormat.JSON: (_json, "application/json"),
}


def conversion_report(
    result: ConversionResult, info: ReportInfo, report_format: ReportFormat
) -> Report:
    """Produit le rapport d'une conversion au format demandé."""
    renderer, media_type = _FORMATS[report_format]
    return Report(renderer(result, info), media_type, report_format.value)
