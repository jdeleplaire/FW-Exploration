"""Score de conformité : 100 x (1 - poids des contrôles non conformes / poids des applicables).

Un contrôle compte une fois, selon sa sévérité, quel que soit le nombre d'éléments en cause. Sont
affichés à part et ne comptent pas : les contrôles indéterminés, et ceux dont tous les constats sont
couverts par une exception en cours de validité.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from fwaudit.audit.result import Status
from fwaudit.audit.rules import Severity


@dataclass(frozen=True, slots=True)
class ControlState:
    """Ce qu'il faut connaître d'un contrôle pour le score.

    Attributes:
        rule_id: identifiant.
        severity: sévérité.
        status: résultat.
        findings: éléments non conformes.
        excepted: éléments non conformes couverts par une exception valide.
    """

    rule_id: str
    severity: Severity
    status: Status
    findings: int = 0
    excepted: int = 0

    @property
    def is_exception(self) -> bool:
        """Vrai si tous les constats sont couverts par une exception."""
        return self.status is Status.NON_COMPLIANT and self.excepted >= self.findings > 0


@dataclass(frozen=True, slots=True)
class Score:
    """Score et décompte des contrôles.

    Attributes:
        value: score de 0 à 100, arrondi vers le bas ; ``None`` si aucun contrôle ne compte.
        applicable: poids des contrôles conformes et non conformes.
        failed: poids des contrôles non conformes.
        counts: nombre de contrôles par statut, hors exceptions.
        exceptions: contrôles entièrement couverts par des exceptions.
    """

    value: int | None
    applicable: int
    failed: int
    counts: Mapping[Status, int]
    exceptions: int


def compute(states: Iterable[ControlState], weights: Mapping[Severity, int]) -> Score:
    """Calcule le score ; une sévérité absente de ``weights`` ne pèse rien."""
    counts = dict.fromkeys(Status, 0)
    exceptions = applicable = failed = 0
    for state in states:
        if state.is_exception:
            exceptions += 1
            continue
        counts[state.status] += 1
        weight = weights.get(state.severity, 0)
        if state.status in {Status.COMPLIANT, Status.NON_COMPLIANT}:
            applicable += weight
        if state.status is Status.NON_COMPLIANT:
            failed += weight
    value = (applicable - failed) * 100 // applicable if applicable else None
    return Score(value, applicable, failed, counts, exceptions)
