"""Score : formule, poids, indéterminés et exceptions à part."""

from fwaudit.audit.result import Status
from fwaudit.audit.rules import Severity
from fwaudit.audit.score import ControlState, compute

WEIGHTS = {Severity.CRITICAL: 10, Severity.HIGH: 5, Severity.MEDIUM: 2, Severity.LOW: 1}
OK, KO = Status.COMPLIANT, Status.NON_COMPLIANT


def state(severity: Severity, status: Status, findings: int = 0, excepted: int = 0) -> ControlState:
    return ControlState("X", severity, status, findings, excepted)


def test_formula() -> None:
    score = compute(
        [
            state(Severity.CRITICAL, OK),
            state(Severity.HIGH, KO, 40),  # compte une fois, quel que soit le nombre de constats
            state(Severity.MEDIUM, OK),
            state(Severity.LOW, KO, 1),
            state(Severity.INFO, KO, 1),  # une information ne pèse rien
        ],
        WEIGHTS,
    )
    assert (score.applicable, score.failed) == (18, 6)
    assert score.value == 66  # 66,67 : jamais arrondi en faveur de la configuration


def test_undetermined_and_exceptions_are_apart() -> None:
    score = compute(
        [
            state(Severity.HIGH, OK),
            state(Severity.CRITICAL, Status.UNDETERMINED),
            state(Severity.CRITICAL, Status.NOT_APPLICABLE),
            state(Severity.CRITICAL, KO, 2, 2),
            state(Severity.HIGH, KO, 2, 1),  # un constat sans exception suffit
        ],
        WEIGHTS,
    )
    assert score.value == 50 and score.exceptions == 1
    assert score.counts[Status.UNDETERMINED] == 1 and score.counts[KO] == 1


def test_no_applicable_control_gives_no_score() -> None:
    assert compute([state(Severity.HIGH, Status.UNDETERMINED)], WEIGHTS).value is None
    assert compute([state(Severity.HIGH, OK)], dict.fromkeys(Severity, 0)).value is None
