"""Évaluation des conditions d'une règle sur les faits d'un sujet (fonctions pures).

Logique à trois valeurs : une comparaison sur un fait inconnu (``None``) est indéterminée, sauf
``empty`` qui le retient. L'indétermination ne se propage que si elle pourrait changer la conclusion
(:mod:`fwaudit.audit.truth`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Any

from fwaudit.audit.catalog import FactValue
from fwaudit.audit.rules import AllOf, AnyOf, Comparison, Condition, NotOf, ServiceSpec
from fwaudit.audit.truth import Truth, every, negate, some
from fwaudit.model.services import (
    ICMP_PROTOCOLS,
    PORT_PROTOCOLS,
    ServiceSet,
    icmp_service,
    ports_service,
    protocol_service,
)

PROTOCOLS = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1, "icmpv6": 58}


@lru_cache(maxsize=512)
def service_of(spec: ServiceSpec) -> ServiceSet:
    """Ensemble de services désigné par une spécification de condition.

    Raises:
        ValueError: protocole inconnu, ports sur un protocole sans ports, plage invalide.
    """
    protocol = (
        spec.protocol if isinstance(spec.protocol, int) else PROTOCOLS.get(spec.protocol.lower())
    )
    if protocol is None:
        raise ValueError(f"protocole inconnu : {spec.protocol}")
    if spec.ports is None:
        if protocol in ICMP_PROTOCOLS:
            return icmp_service(protocol)
        return protocol_service(protocol)
    if protocol not in PORT_PROTOCOLS:
        raise ValueError(f"le protocole {spec.protocol} n'a pas de ports")
    first, _, last = spec.ports.partition("-")
    start, end = int(first), int(last or first)
    if start > end:
        raise ValueError(f"plage de ports inversée : {spec.ports}")
    return ports_service(protocol, (start, end))


def _overlaps(value: FactValue, specs: tuple[ServiceSpec, ...]) -> bool:
    return isinstance(value, ServiceSet) and any(value.overlaps(service_of(s)) for s in specs)


def _is_empty(value: FactValue) -> bool:
    if value is None:
        return True
    if isinstance(value, ServiceSet | tuple | dict | str):
        return not value
    return False


def _ordered(test: Callable[[int, int], bool]) -> Callable[[FactValue, Any], bool]:
    def check(value: FactValue, argument: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and test(value, argument)

    return check


_OPERATIONS: Mapping[str, Callable[[FactValue, Any], bool]] = {
    "is": lambda v, a: isinstance(v, bool) and v is a,
    "eq": lambda v, a: v == a,
    "ne": lambda v, a: v != a,
    "in": lambda v, a: v in a,
    "not_in": lambda v, a: v not in a,
    "lt": _ordered(lambda v, a: v < a),
    "le": _ordered(lambda v, a: v <= a),
    "gt": _ordered(lambda v, a: v > a),
    "ge": _ordered(lambda v, a: v >= a),
    "contains": lambda v, a: isinstance(v, tuple) and a in v,
    "not_contains": lambda v, a: isinstance(v, tuple) and a not in v,
    "contains_any": lambda v, a: isinstance(v, tuple) and any(x in v for x in a),
    "empty": lambda v, a: _is_empty(v) is a,
    "overlaps": _overlaps,
    "has_key": lambda v, a: isinstance(v, Mapping) and a in v,
}


def compare(comparison: Comparison, facts: Mapping[str, FactValue]) -> Truth:
    """Évalue une comparaison ; indéterminée si le fait est inconnu."""
    operator, argument = comparison.operator
    value = facts.get(comparison.fact)
    if value is None and operator != "empty":
        return None
    return _OPERATIONS[operator](value, argument)


def matches(condition: Condition, facts: Mapping[str, FactValue]) -> Truth:
    """Évalue un arbre de conditions."""
    if isinstance(condition, Comparison):
        return compare(condition, facts)
    if isinstance(condition, NotOf):
        return negate(matches(condition.not_, facts))
    if isinstance(condition, AllOf):
        return every(matches(child, facts) for child in condition.all)
    if isinstance(condition, AnyOf):
        return some(matches(child, facts) for child in condition.any)
    raise TypeError(type(condition).__name__)  # pragma: no cover - union fermée


SUPPORTED_OPERATORS = frozenset(_OPERATIONS)
