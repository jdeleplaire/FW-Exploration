"""Rapport d'audit au format PDF : mêmes sections que le rapport HTML, mise en page texte."""

from __future__ import annotations

from datetime import UTC

from fwaudit.audit.result import AuditResult, Control, Finding
from fwaudit.audit.rules import Severity
from fwaudit.reports.pdf import Color, PdfBuilder, Style
from fwaudit.reports.view import (
    SEVERITY_LABELS,
    STATUS_LABELS,
    TO_VERIFY,
    ReportInfo,
    ReportView,
    build_view,
    location,
    reference_text,
    timestamp,
)

COLORS: dict[Severity, Color] = {
    Severity.CRITICAL: (0.5, 0.11, 0.11),
    Severity.HIGH: (0.73, 0.11, 0.11),
    Severity.MEDIUM: (0.71, 0.33, 0.04),
    Severity.LOW: (0.11, 0.31, 0.85),
    Severity.INFO: (0.29, 0.33, 0.39),
}
WARNING_STYLE = Style(bold=True, color=(0.47, 0.21, 0.06))
BOLD = Style(bold=True)
INDENT = 14
LABEL = 14  # largeur des libellés « Élément     : »


def _header(pdf: PdfBuilder, view: ReportView) -> None:
    r, info = view.result, view.info
    pdf.text(info.title, Style(16, bold=True))
    pdf.text(f"Fichier audité : {info.source_name}", Style(10))
    pdf.heading("Contexte")
    packs = ", ".join(f"{p.id} {p.version}" for p in r.packs)
    for label, value in (
        ("Empreinte SHA-256", r.document.file_sha256),
        ("Constructeur", r.document.vendor),
        ("Équipements", ", ".join(r.document.devices)),
        ("Analyseur", f"{r.document.parser} {r.document.parser_version}"),
        ("Importé le", timestamp(r.document.imported_at)),
        ("Audité le", f"{timestamp(r.evaluated_at)} (moteur {r.engine_version})"),
        ("Packs de règles", packs),
        ("Rapport généré", f"{timestamp(info.generated_at)} par {info.generated_by}"),
    ):
        pdf.text(f"{label:<18} {value}")


def _summary(pdf: PdfBuilder, view: ReportView) -> None:
    pdf.heading("Synthèse")
    for severity, label, count in view.summary:
        pdf.text(f"{label:<12} {count:>6}", Style(bold=count > 0, color=COLORS[severity]))
    pdf.text(f"{'Total':<12} {len(view.findings):>6}", BOLD)
    counts = view.counts
    pdf.space(4)
    errors = f", {counts.errors} en erreur" if counts.errors else ""
    pdf.text(
        f"{counts.total} contrôles, dont {counts.applicable} applicables à ce document ; "
        f"{counts.with_findings} non conformes, {counts.undetermined} indéterminés{errors}."
    )
    pdf.text(
        f"{view.undetermined} éléments indéterminés, non détaillés ici : voir l'application ou les "
        "rapports CSV et JSON."
    )


def _warnings(pdf: PdfBuilder, view: ReportView) -> None:
    if not (view.errors or view.result.notes or view.to_verify):
        return
    pdf.heading("Avertissements")
    if view.errors:
        pdf.text("Règles non évaluées (erreur) : leurs constats éventuels manquent.", BOLD)
        for outcome in view.errors:
            pdf.text(f"- {outcome.rule_id} : {outcome.error}", indent=INDENT)
    if view.result.notes:
        pdf.text("Couverture de l'analyse : points non examinés.", WARNING_STYLE)
        for note in view.result.notes:
            pdf.text(f"- {note}", indent=INDENT)
    if view.to_verify:
        pdf.text(
            "Références à vérifier : la référence exacte de ces règles n'a pas encore été "
            "confirmée sur le document source.",
            WARNING_STYLE,
        )
        for rule_id, title in view.to_verify:
            pdf.text(f"- {rule_id} : {title}", indent=INDENT)


def _finding(pdf: PdfBuilder, finding: Finding, control: Control) -> None:
    pdf.space(6)
    pdf.ensure(9 * 1.3 * 4)
    label = SEVERITY_LABELS[finding.severity].upper()
    pdf.text(
        f"[{label}] {finding.rule_id} - {control.title}",
        Style(10, bold=True, color=COLORS[finding.severity]),
    )
    pdf.text(finding.message, indent=INDENT)
    pdf.text(
        f"Élément     : {location(finding)} ({control.subject.value})", indent=INDENT, hanging=LABEL
    )
    reference = reference_text(control.reference)
    if control.reference_a_verifier:
        reference += f" [{TO_VERIFY}]"
    pdf.text(f"Référence   : {reference}", indent=INDENT, hanging=LABEL)
    pdf.text(f"Remédiation : {control.remediation}", indent=INDENT, hanging=LABEL)


def _findings(pdf: PdfBuilder, view: ReportView) -> None:
    findings = view.findings
    pdf.heading(f"Constats ({len(findings)})")
    if not findings:
        pdf.text("Aucun constat.")
    for done, (finding, control) in enumerate(findings):
        if pdf.full:
            pdf.text(
                f"Rapport PDF tronqué : {len(findings) - done} constats non affichés. "
                "Les rapports CSV et JSON sont complets.",
                Style(bold=True, color=COLORS[Severity.HIGH]),
            )
            return
        _finding(pdf, finding, control)


def _outcomes(pdf: PdfBuilder, view: ReportView) -> None:
    pdf.new_page()
    pdf.heading("Bilan par contrôle")
    pdf.text(f"{'Contrôle':<16} {'Sévérité':<11} {'Résultat':<14} {'Const.':>6}  Titre", BOLD)
    for o in view.result.controls:
        status = STATUS_LABELS[o.status]
        line = f"{o.rule_id:<16} {SEVERITY_LABELS[o.severity]:<11} {status:<14} {o.findings:>6}"
        pdf.text(f"{line}  {o.title}")
        if o.error:
            pdf.text(f"erreur : {o.error}", Style(color=COLORS[Severity.HIGH]), indent=INDENT)


def pdf_report(result: AuditResult, info: ReportInfo) -> bytes:
    """Rapport PDF complet (tronqué au-delà de :data:`~fwaudit.reports.pdf.MAX_PAGES` pages)."""
    view = build_view(result, info)
    pdf = PdfBuilder(info.title)
    _header(pdf, view)
    _summary(pdf, view)
    _warnings(pdf, view)
    _findings(pdf, view)
    _outcomes(pdf, view)
    created = info.generated_at.astimezone(UTC).strftime("D:%Y%m%d%H%M%SZ")
    return pdf.build(created=created)
