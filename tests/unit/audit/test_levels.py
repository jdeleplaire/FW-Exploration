"""Audit par niveau : définition unique des constats, héritage, scores et moyenne."""

from __future__ import annotations

import pytest

from fwaudit.audit.engine import evaluate
from fwaudit.audit.levels import Excepted, LevelScore, LevelScores, level_name, level_scores
from fwaudit.audit.loader import RulePack
from fwaudit.audit.result import AuditResult, Finding, Status
from fwaudit.audit.rules import Severity
from fwaudit.model.base import OriginLevel
from fwaudit.model.document import NirDocument
from fwaudit.model.scope import ScopeRef
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.registry import detect_parser
from tests.bundles import bundle

from .conftest import NOW

WEIGHTS = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
PARIS = ScopeRef(level=OriginLevel.DEVICE_GROUP, name="paris")
SHARED = ScopeRef(level=OriginLevel.SHARED)


@pytest.fixture(scope="module")
def document() -> NirDocument:
    """Export groupé synthétique."""
    data = bundle()
    request = ParseRequest(data, "lot.tgz", NOW, bytes(range(32)))
    return detect_parser(data).parse(request).document


@pytest.fixture
def result(document: NirDocument, packs: list[RulePack]) -> AuditResult:
    """Analyse de l'export groupé."""
    return evaluate(document, packs, now=NOW)


def found(result: AuditResult, rule: str, name: str) -> list[Finding]:
    """Constats non conformes d'un contrôle sur un élément."""
    return [
        f
        for f in result.of_status(Status.NON_COMPLIANT)
        if (f.rule_id, f.element_name) == (rule, name)
    ]


def level(scores: LevelScores, name: str | None) -> LevelScore:
    """Scores du niveau nommé ``name``."""
    return next(s for s in scores.levels if s.scope.ref.name == name)


def test_an_inherited_rule_is_found_once_where_it_is_defined(result: AuditResult) -> None:
    (finding,) = found(result, "ANSSI-FLT-001", "paris-tout")
    assert finding.definer == PARIS and len(finding.affected) == 2
    (shared,) = found(result, "ANSSI-FLT-004", "shared-tout-ouvert-web")
    assert shared.definer == SHARED and len(shared.affected) == 3
    (local,) = found(result, "ANSSI-FLT-004", "local-sans-log")
    assert local.definer is None and len(local.affected) == 1
    assert local.tracking_id == local.element_id
    counted = next(c for c in result.controls if c.rule_id == "ANSSI-FLT-004")
    total = [f for f in result.of_status(Status.NON_COMPLIANT) if f.rule_id == "ANSSI-FLT-004"]
    assert counted.findings == len(total) == 3


def test_settings_are_found_where_they_are_set(result: AuditResult) -> None:
    (telnet,) = found(result, "ANSSI-ADM-001", "ethernet1/2")
    assert telnet.definer == ScopeRef(level=OriginLevel.TEMPLATE, name="tpl-base")
    assert len(telnet.affected) == 3
    # NTP absent : aucune définition à corriger, chaque équipement garde son constat.
    missing = [f for f in result.of_status(Status.NON_COMPLIANT) if f.rule_id == "ANSSI-ADM-003"]
    assert {f.device for f in missing} == {"fw-lyon-01", "fw-isole", "panorama-lot"}
    assert all(f.definer is None for f in missing)


def test_partly_masked_rule_is_not_blamed_on_its_level(result: AuditResult) -> None:
    """« paris-tout » masque la règle partagée, utile à Lyon : le constat va à « paris »."""
    (finding,) = found(result, "ANSSI-FLT-009", "shared-refus-final")
    assert finding.definer == PARIS and finding.partial
    assert any("partagé (Panorama)" in e.value for e in finding.evidence)
    local = found(result, "ANSSI-FLT-013", "local-ssh")
    assert [f.definer for f in local] == [None]


def test_scores_separate_own_and_inherited_findings(result: AuditResult) -> None:
    scores = level_scores(result, (), WEIGHTS)
    paris, france, shared = (level(scores, name) for name in ("paris", "france", None))
    assert paris.own_findings == 7 and paris.inherited_findings == 16
    assert shared.inherited_findings == 0 and shared.own == shared.total
    assert paris.total.value is not None and paris.own.value is not None
    assert paris.total.value < paris.own.value
    assert france.total.value is not None
    assert not level(scores, "vide").audited
    assert level(scores, "vide").total.value is None


def test_average_is_the_simple_mean_of_firewalls(result: AuditResult) -> None:
    scores = level_scores(result, (), WEIGHTS)
    values = {f.firewall.name: f.score.value for f in scores.firewalls}
    console = values.pop("panorama-lot")
    assert console is not None
    assert len(values) == scores.averaged == 4
    assert scores.average == sum(v or 0 for v in values.values()) // 4


def test_exception_on_a_definition_counts_for_each_heir(result: AuditResult) -> None:
    before = level_scores(result, (), WEIGHTS)
    (finding,) = found(result, "ANSSI-ADM-001", "ethernet1/2")
    accepted = Excepted(finding.rule_id, finding.definer, finding.affected)
    after = level_scores(result, (accepted,), WEIGHTS)
    for name in ("tpl-base", "pile-paris", "pile-lyon"):
        assert level(after, name).total.exceptions == level(before, name).total.exceptions + 1
    assert level(after, "paris").total == level(before, "paris").total
    raised = {f.firewall.name for f in after.firewalls if f.score.exceptions}
    assert raised == {"fw-paris-01", "fw-paris-02", "fw-lyon-01"}


def test_failed_control_is_undetermined_everywhere(
    document: NirDocument, packs: list[RulePack], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> Status:
        raise ValueError("fait illisible")

    monkeypatch.setattr("fwaudit.audit.engine.status_of", broken)
    result = evaluate(document, packs, now=NOW)
    assert not result.findings and any(c.error for c in result.controls)
    assert {t.status for f in result.firewalls for t in f.controls.values()} == {
        Status.UNDETERMINED
    }
    audited = [v for v in result.levels if v.scope.contexts]
    assert all(v.own and v.total for v in audited)


def test_single_firewall_has_no_level(packs: list[RulePack], document: NirDocument) -> None:
    alone = document.model_copy(update={"scopes": ()})
    result = evaluate(alone, packs, now=NOW)
    assert not result.levels and not result.firewalls
    assert len(found(result, "ANSSI-FLT-001", "paris-tout")) == 2
    assert all(f.definer is None and not f.affected for f in result.findings)
    assert level_scores(result, (), WEIGHTS).average is None


def test_level_names() -> None:
    assert level_name(PARIS) == "device group « paris »"
    assert level_name(ScopeRef(level=OriginLevel.PREDEFINED)) == "predefined"
