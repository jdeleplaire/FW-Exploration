"""Plan d'action : un constat par ligne, avec son suivi, pour Excel et CSV."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Final

from fwaudit.reports.view import (
    SEVERITY_LABELS,
    STATUS_LABELS,
    ReportData,
    clean,
    concerned,
    control_reference,
    defined_in,
    evidence_text,
    follow_up_text,
    source_text,
)

#: Colonne et largeur dans Excel, en caractères. Les deux dernières sont à remplir par l'équipe.
COLUMNS: Final = (
    ("Gravité", 11),
    ("Résultat", 14),
    ("Contrôle", 16),
    ("Équipement", 18),
    ("Contexte", 16),
    ("Niveau à corriger", 24),
    ("Concerne", 30),
    ("Élément", 26),
    ("Constat", 48),
    ("Preuve", 48),
    ("Recommandation", 52),
    ("Référence", 42),
    ("Emplacement", 28),
    ("Suivi", 22),
    ("Commentaire", 34),
    ("Justification de l'exception", 34),
    ("Responsable", 18),
    ("Échéance", 14),
)
FINDING: Final = 8


def plan_rows(data: ReportData) -> Iterator[tuple[str, ...]]:
    """Lignes du plan, non conformes d'abord, du plus grave au moins grave."""
    controls = {c.rule_id: c for c in data.result.controls}
    shared = {rule: (c.remediation, control_reference(c)) for rule, c in controls.items()}
    for finding in data.result.findings:
        remediation, reference = shared[finding.rule_id]
        up = data.follow_up(finding)
        row = (
            SEVERITY_LABELS[finding.severity],
            STATUS_LABELS[finding.status],
            finding.rule_id,
            finding.device,
            finding.context,
            defined_in(finding),
            ", ".join(concerned(data.result, finding)),
            finding.element_name,
            finding.message,
            evidence_text(finding),
            remediation,
            reference,
            source_text(finding),
            follow_up_text(up),
            up.comment,
            up.justification,
            "",
            "",
        )
        yield tuple(clean(cell) for cell in row)
