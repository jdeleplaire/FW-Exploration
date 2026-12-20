"""Tests du schéma des règles d'audit (validation Pydantic)."""

from typing import Any

import pytest
from pydantic import ValidationError

from fwaudit.audit.rules import (
    MAX_DEPTH,
    AllOf,
    AnyOf,
    AuditRule,
    Comparison,
    NotOf,
    PackManifest,
    Remediation,
    Severity,
    iter_comparisons,
)

from .conftest import manifest_data, rule_data


def test_minimal_rule_is_valid() -> None:
    rule = AuditRule.model_validate(rule_data())
    assert rule.vendors == ("any",)
    assert rule.message == "{name}"
    assert not rule.reference_a_verifier
    assert isinstance(rule.condition.match, Comparison)
    assert rule.condition.match.operator == ("is", False)


def test_severity_rank_is_increasing() -> None:
    ranks = [s.rank for s in Severity]
    assert ranks == sorted(ranks)
    assert Severity.CRITICAL.rank > Severity.INFO.rank


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "anssi-flt-001"},
        {"id": "ANSSI"},
        {"severity": "urgent"},
        {"referential": "cis"},
        {"unknown_field": 1},
        {"reference": {"document": "x"}},
        {"remediation": {}},
        {"title": "ab"},
    ],
)
def test_invalid_rules_are_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        AuditRule.model_validate(rule_data(**overrides))


@pytest.mark.parametrize(
    "match",
    [
        {"fact": "enabled"},
        {"fact": "enabled", "is": True, "eq": 1},
        {"fact": "Enabled", "is": True},
        {"fact": "services", "overlaps": [{"protocol": "tcp", "ports": "4a"}]},
        {"all": []},
        {"all": [{"fact": "enabled", "is": True}], "extra": 1},
    ],
)
def test_invalid_conditions_are_refused(match: dict[str, Any]) -> None:
    condition = {"subject": "security_rule", "match": match}
    with pytest.raises(ValidationError):
        AuditRule.model_validate(rule_data(condition=condition))


def test_condition_tree_is_parsed_with_aliases() -> None:
    match = {
        "all": [
            {"fact": "action", "in": ["allow"]},
            {"any": [{"not": {"fact": "logged", "is": True}}, {"fact": "position", "gt": 3}]},
        ]
    }
    rule = AuditRule.model_validate(rule_data(condition={"subject": "rulebase", "match": match}))
    tree = rule.condition.match
    assert isinstance(tree, AllOf)
    assert isinstance(tree.all[1], AnyOf)
    assert isinstance(tree.all[1].any[0], NotOf)
    assert [c.operator for c in iter_comparisons(tree)] == [
        ("in", ("allow",)),
        ("is", True),
        ("gt", 3),
    ]


def test_condition_depth_is_bounded() -> None:
    match: dict[str, Any] = {"fact": "enabled", "is": True}
    for _ in range(MAX_DEPTH + 1):
        match = {"not": match}
    with pytest.raises(ValidationError, match="trop imbriquée"):
        AuditRule.model_validate(rule_data(condition={"subject": "rulebase", "match": match}))


def test_remediation_falls_back_to_generic() -> None:
    remediation = Remediation(generic="Générique.", paloalto="PAN-OS.")
    assert remediation.for_vendor("paloalto") == "PAN-OS."
    assert remediation.for_vendor("fortinet") == "Générique."
    assert remediation.for_vendor("inconnu") == "Générique."


def test_manifest_validation() -> None:
    assert PackManifest.model_validate(manifest_data()).kind == "rules"
    bad: dict[str, Any]
    for bad in ({"id": "Anssi"}, {"version": "1.0"}, {"nir": []}, {"kind": "other"}):
        with pytest.raises(ValidationError):
            PackManifest.model_validate(manifest_data(**bad))
