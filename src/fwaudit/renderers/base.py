"""Contrat commun des renderers : NIR vers configuration native (ADR-0004).

Un renderer **n'envoie jamais** rien à un équipement : il produit un texte exporté, accompagné
d'un rapport des pertes et des points à reprendre (secrets absents, éléments non traduisibles).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.vendors import checkpoint


@dataclass(frozen=True)
class RenderResult:
    """Sortie d'un renderer.

    Attributes:
        text: configuration native produite.
        filename: nom de fichier suggéré pour l'export.
        media_type: type MIME du texte.
        report: pertes et points à reprendre.
    """

    text: str
    filename: str
    media_type: str
    report: ConversionReport


def layered_policy_issues(context: Context) -> list[ConversionIssue]:
    """Points bloquants d'une politique à couches rendue dans une liste de règles unique.

    Mettre bout à bout des couches ordonnées change le sens de la politique : le trafic accepté par
    la première ne passerait plus par les suivantes. Une règle dont le NIR ne porte qu'une
    approximation ne doit pas non plus être convertie sans revue (ADR-0017).
    """
    issues = [
        ConversionIssue(
            element_id=rulebase.id,
            feature="policy.ordered_layers",
            severity=Severity.BLOCKING,
            explanation=f"« {rulebase.name} » est une couche complémentaire : tout trafic doit "
            "aussi être accepté par la première. Mise à la suite, elle n'a plus d'effet sur ce "
            "trafic ; la politique est à réécrire.",
        )
        for rulebase in context.rulebases
        if rulebase.vendor_extensions.get(checkpoint.EXT_COMPLEMENTARY)
    ]
    for rule in (rule for rulebase in context.rulebases for rule in rulebase.rules):
        notes = checkpoint.as_strings(rule.vendor_extensions.get(checkpoint.EXT_APPROXIMATED))
        if notes:
            issues.append(
                ConversionIssue(
                    element_id=rule.id,
                    feature="policy.approximated",
                    severity=Severity.BLOCKING,
                    explanation=f"Règle « {rule.name} » : critères d'origine non représentés "
                    f"exactement ({', '.join(notes)}), à reprendre à la main.",
                )
            )
    return issues


class Renderer(Protocol):
    """Renderer vers un format de configuration."""

    name: str
    vendor: Vendor

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration native du document."""
        ...  # pragma: no cover - protocole
