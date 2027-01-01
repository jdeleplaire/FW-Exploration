"""Tests de l'évaluation des conditions (opérateurs, logique à trois valeurs)."""

from collections.abc import Mapping
from typing import Any

import pytest

from fwaudit.audit.catalog import OPERATORS, FactValue
from fwaudit.audit.conditions import SUPPORTED_OPERATORS, compare, matches, service_of
from fwaudit.audit.rules import AuditRule, Comparison, ServiceSpec
from fwaudit.model.services import ANY_SERVICE, NO_SERVICE, ports_service

from .conftest import rule_data

SMB = ports_service(6, (445, 445))
FACTS: Mapping[str, FactValue] = {
    "flag": True,
    "off": False,
    "count": 3,
    "name": "admin",
    "list": ("v1", "v3"),
    "none": None,
    "services": SMB,
    "nothing": NO_SERVICE,
    "ext": {"paloalto.service": "application-default"},
    "blank": "",
}


def comparison(data: dict[str, Any]) -> Comparison:
    return Comparison.model_validate(data)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"fact": "flag", "is": True}, True),
        ({"fact": "off", "is": True}, False),
        ({"fact": "count", "is": True}, False),
        ({"fact": "count", "eq": 3}, True),
        ({"fact": "count", "ne": 3}, False),
        ({"fact": "name", "in": ["admin", "root"]}, True),
        ({"fact": "name", "not_in": ["admin"]}, False),
        ({"fact": "count", "lt": 4}, True),
        ({"fact": "count", "le": 3}, True),
        ({"fact": "count", "gt": 3}, False),
        ({"fact": "count", "ge": 3}, True),
        ({"fact": "flag", "gt": 0}, False),
        ({"fact": "list", "contains": "v1"}, True),
        ({"fact": "list", "not_contains": "v2c"}, True),
        ({"fact": "list", "contains_any": ["v2c", "v3"]}, True),
        ({"fact": "list", "contains_any": ["v2c"]}, False),
        ({"fact": "list", "empty": False}, True),
        ({"fact": "nothing", "empty": True}, True),
        ({"fact": "blank", "empty": True}, True),
        ({"fact": "count", "empty": False}, True),
        ({"fact": "services", "overlaps": [{"protocol": "tcp", "ports": "440-450"}]}, True),
        ({"fact": "services", "overlaps": [{"protocol": "udp", "ports": "445"}]}, False),
        ({"fact": "ext", "has_key": "paloalto.service"}, True),
        ({"fact": "ext", "has_key": "autre"}, False),
    ],
)
def test_operators(data: dict[str, Any], expected: bool) -> None:
    assert compare(comparison(data), FACTS) is expected


@pytest.mark.parametrize(
    "data",
    [
        {"fact": "none", "is": False},
        {"fact": "none", "eq": 0},
        {"fact": "none", "ne": 0},
        {"fact": "none", "in": [0]},
        {"fact": "none", "not_in": [0]},
        {"fact": "none", "lt": 1},
        {"fact": "none", "contains": "x"},
        {"fact": "none", "not_contains": "x"},
        {"fact": "none", "contains_any": ["x"]},
        {"fact": "none", "overlaps": [{"protocol": "tcp"}]},
        {"fact": "none", "has_key": "x"},
        {"fact": "absent", "eq": 1},
    ],
)
def test_unknown_facts_are_undetermined(data: dict[str, Any]) -> None:
    assert compare(comparison(data), FACTS) is None


def test_unknown_fact_is_empty() -> None:
    assert compare(comparison({"fact": "none", "empty": True}), FACTS)


def test_every_operator_has_an_implementation() -> None:
    assert set().union(*OPERATORS.values()) == SUPPORTED_OPERATORS


@pytest.mark.parametrize(
    ("match", "expected"),
    [
        ({"not": {"fact": "none", "is": True}}, None),
        ({"all": [{"fact": "none", "is": True}, {"fact": "off", "is": True}]}, False),
        ({"all": [{"fact": "none", "is": True}, {"fact": "flag", "is": True}]}, None),
        ({"any": [{"fact": "none", "is": True}, {"fact": "flag", "is": True}]}, True),
        ({"any": [{"fact": "none", "is": True}, {"fact": "off", "is": True}]}, None),
    ],
)
def test_doubt_spreads_only_when_it_matters(match: dict[str, Any], expected: bool | None) -> None:
    rule = AuditRule.model_validate(rule_data(condition={"subject": "rulebase", "match": match}))
    assert matches(rule.condition.match, FACTS) is expected


def test_condition_trees() -> None:
    match = {
        "all": [
            {"fact": "flag", "is": True},
            {"any": [{"fact": "count", "gt": 10}, {"not": {"fact": "name", "eq": "root"}}]},
        ]
    }
    rule = AuditRule.model_validate(rule_data(condition={"subject": "rulebase", "match": match}))
    assert matches(rule.condition.match, FACTS)
    assert not matches(rule.condition.match, {**FACTS, "name": "root"})
    assert not matches(rule.condition.match, {**FACTS, "flag": False})


@pytest.mark.parametrize(
    ("spec", "probe", "expected"),
    [
        (ServiceSpec(protocol="tcp", ports="445"), SMB, True),
        (ServiceSpec(protocol="TCP", ports="1-1000"), SMB, True),
        (ServiceSpec(protocol=6), SMB, True),
        (ServiceSpec(protocol="icmp"), SMB, False),
        (ServiceSpec(protocol="icmpv6"), ANY_SERVICE, True),
        (ServiceSpec(protocol=47), SMB, False),
    ],
)
def test_service_of(spec: ServiceSpec, probe: Any, expected: bool) -> None:
    assert service_of(spec).overlaps(probe) is expected


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        (ServiceSpec(protocol="gre"), "protocole inconnu"),
        (ServiceSpec(protocol="icmp", ports="1"), "n'a pas de ports"),
        (ServiceSpec(protocol="tcp", ports="20-10"), "plage de ports inversée"),
    ],
)
def test_invalid_service_specs(spec: ServiceSpec, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        service_of(spec)
