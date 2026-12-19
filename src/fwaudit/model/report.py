"""Rapport de conversion : pertes et ambiguïtés, jamais silencieuses (ADR-0004 §8)."""

from __future__ import annotations

from enum import StrEnum

from fwaudit.model.base import ElementId, NirModel


class Severity(StrEnum):
    """Criticité d'un point de conversion, de la plus faible à la plus forte."""

    INFO = "info"
    WARNING = "warning"
    LOSS = "loss"
    BLOCKING = "blocking"


class ConversionIssue(NirModel):
    """Élément non traduit, approximé ou ambigu.

    Attributes:
        element_id: élément source concerné.
        feature: fonctionnalité en cause (``application``, ``nat.bidirectional``…).
        severity: criticité.
        explanation: explication destinée à l'utilisateur.
        proposed_action: action proposée.
    """

    element_id: ElementId | None = None
    feature: str
    severity: Severity
    explanation: str
    proposed_action: str | None = None


class ConversionReport(NirModel):
    """Rapport d'une conversion.

    Attributes:
        issues: points relevés.
    """

    issues: tuple[ConversionIssue, ...] = ()

    @property
    def incomplete(self) -> bool:
        """Vrai si un point bloquant impose un acquittement explicite avant export."""
        return any(issue.severity == Severity.BLOCKING for issue in self.issues)

    def with_issue(self, issue: ConversionIssue) -> ConversionReport:
        """Nouveau rapport complété d'un point (les rapports sont immuables)."""
        return ConversionReport(issues=(*self.issues, issue))
