"""Vue d'un résultat d'audit commune à tous les formats : libellés français, regroupements.

Chaque format (HTML, PDF, CSV) lit cette vue plutôt que le résultat brut : les libellés, l'ordre
des sections et les avertissements (références à vérifier, couverture, erreurs) sont ainsi
identiques d'un format à l'autre.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from fwaudit.audit.result import AuditResult, Finding, RuleOutcome
from fwaudit.audit.rules import Reference, Severity

SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: "Critique",
    Severity.HIGH: "Élevée",
    Severity.MEDIUM: "Moyenne",
    Severity.LOW: "Faible",
    Severity.INFO: "Information",
}
TO_VERIFY = "référence à vérifier"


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
    """Bilan chiffré des règles."""

    total: int
    applicable: int
    with_findings: int
    errors: int


@dataclass(frozen=True, slots=True)
class ReportView:
    """Contenu d'un rapport, prêt à être mis en forme.

    Attributes:
        info: en-tête.
        result: résultat d'audit d'origine.
        summary: constats par sévérité, avec leur libellé, de la plus grave à la plus faible.
        counts: bilan des règles.
        to_verify: règles appliquées dont la référence doit être vérifiée (identifiant, titre).
        errors: règles en erreur.
    """

    info: ReportInfo
    result: AuditResult
    summary: tuple[tuple[Severity, str, int], ...]
    counts: OutcomeCounts
    to_verify: tuple[tuple[str, str], ...]
    errors: tuple[RuleOutcome, ...]


def build_view(result: AuditResult, info: ReportInfo) -> ReportView:
    """Construit la vue d'un résultat."""
    counts = result.summary()
    outcomes = result.outcomes
    return ReportView(
        info=info,
        result=result,
        summary=tuple((s, SEVERITY_LABELS[s], counts[s.value]) for s in reversed(Severity)),
        counts=OutcomeCounts(
            total=len(outcomes),
            applicable=sum(o.applicable for o in outcomes),
            with_findings=sum(o.findings > 0 for o in outcomes),
            errors=sum(o.error is not None for o in outcomes),
        ),
        to_verify=tuple(
            (o.rule_id, o.title) for o in outcomes if o.applicable and o.reference_a_verifier
        ),
        errors=tuple(o for o in outcomes if o.error is not None),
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
