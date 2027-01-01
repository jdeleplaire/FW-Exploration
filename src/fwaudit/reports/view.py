"""Vue d'un résultat d'audit commune à tous les formats : libellés français, regroupements.

Chaque format (HTML, PDF, CSV) lit cette vue plutôt que le résultat brut : les libellés, l'ordre
des sections et les avertissements (références à vérifier, couverture, erreurs) sont ainsi
identiques d'un format à l'autre.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from fwaudit.audit.result import AuditResult, Control, Finding, Status
from fwaudit.audit.rules import Reference, Severity

SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: "Critique",
    Severity.HIGH: "Haute",
    Severity.MEDIUM: "Moyenne",
    Severity.LOW: "Basse",
    Severity.INFO: "Information",
}
TO_VERIFY = "référence à vérifier"
STATUS_LABELS: dict[Status, str] = {
    Status.COMPLIANT: "Conforme",
    Status.NON_COMPLIANT: "Non conforme",
    Status.NOT_APPLICABLE: "Non applicable",
    Status.UNDETERMINED: "Indéterminé",
}


@dataclass(frozen=True, slots=True)
class ReportInfo:
    """Informations d'en-tête fournies par l'appelant (hors résultat d'audit).

    Attributes:
        title: titre du rapport.
        source_name: nom du fichier audité (déjà réduit à un nom simple par l'import).
        generated_at: date de génération du rapport (avec fuseau).
        generated_by: identifiant de la personne qui l'a demandé.
    """

    title: str
    source_name: str
    generated_at: datetime
    generated_by: str


@dataclass(frozen=True, slots=True)
class OutcomeCounts:
    """Bilan chiffré des contrôles."""

    total: int
    applicable: int
    with_findings: int
    undetermined: int
    errors: int


@dataclass(frozen=True, slots=True)
class ReportView:
    """Contenu d'un rapport, prêt à être mis en forme.

    Attributes:
        info: en-tête.
        result: résultat d'audit d'origine.
        findings: constats non conformes, avec leur contrôle.
        undetermined: nombre d'éléments pour lesquels un contrôle ne conclut pas.
        summary: constats par sévérité, avec leur libellé, de la plus grave à la plus faible.
        counts: bilan des contrôles.
        to_verify: règles appliquées dont la référence doit être vérifiée (identifiant, titre).
        errors: règles en erreur.
    """

    info: ReportInfo
    result: AuditResult
    findings: tuple[tuple[Finding, Control], ...]
    undetermined: int
    summary: tuple[tuple[Severity, str, int], ...]
    counts: OutcomeCounts
    to_verify: tuple[tuple[str, str], ...]
    errors: tuple[Control, ...]


def build_view(result: AuditResult, info: ReportInfo) -> ReportView:
    """Construit la vue d'un résultat."""
    counts = result.summary()
    controls = result.controls
    by_id = {c.rule_id: c for c in controls}
    return ReportView(
        info=info,
        result=result,
        findings=tuple((f, by_id[f.rule_id]) for f in result.of_status(Status.NON_COMPLIANT)),
        undetermined=len(result.of_status(Status.UNDETERMINED)),
        summary=tuple((s, SEVERITY_LABELS[s], counts[s.value]) for s in reversed(Severity)),
        counts=OutcomeCounts(
            total=len(controls),
            applicable=sum(c.status is not Status.NOT_APPLICABLE for c in controls),
            with_findings=sum(c.findings > 0 for c in controls),
            undetermined=sum(c.status is Status.UNDETERMINED for c in controls),
            errors=sum(c.error is not None for c in controls),
        ),
        to_verify=tuple(
            (c.rule_id, c.title)
            for c in controls
            if c.status is not Status.NOT_APPLICABLE and c.reference_a_verifier
        ),
        errors=tuple(c for c in controls if c.error is not None),
    )


def reference_text(reference: Reference) -> str:
    """Référence sur une ligne : document, section, version."""
    parts = [reference.document]
    if reference.section:
        parts.append(f"section {reference.section}")
    if reference.version:
        parts.append(reference.version)
    return ", ".join(parts)


def location(finding: Finding) -> str:
    """Emplacement de l'élément : équipement / contexte / élément."""
    return f"{finding.device} / {finding.context} / {finding.element_name}"


def timestamp(value: datetime) -> str:
    """Date lisible et non ambiguë (ISO 8601, à la minute, avec décalage)."""
    return value.isoformat(timespec="minutes")
