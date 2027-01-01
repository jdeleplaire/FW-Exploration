"""Preuve d'un constat : faits cités par le contrôle, en français, avec leur valeur."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from fwaudit.audit.catalog import LABELS, FactValue
from fwaudit.audit.result import Evidence
from fwaudit.audit.rules import RuleCondition, Subject
from fwaudit.model.services import ServiceSet

UNKNOWN: Final = "indéterminé"
MAX_ITEMS: Final = 10
MAX_VALUE: Final = 400
_PROTOCOLS: Final = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 132: "SCTP"}
_LAST_PORT: Final = 65535
_LAST_PROTOCOL: Final = 255
#: Faits qui éclairent un autre fait sans figurer dans la condition.
_RELATED: Final[Mapping[str, tuple[str, ...]]] = {
    "shadowed": ("shadowed_by", "shadow_doubt"),
    "duplicated": ("duplicate_of",),
    "referenced": ("referenced_by_name",),
}
#: Faits propres au constructeur, sans présentation neutre.
_OMITTED: Final = frozenset({"extensions"})
_WORDS: Final[Mapping[str, Mapping[str, str]]] = {
    "action": {"allow": "autoriser", "deny": "refuser", "reject": "rejeter"},
    "origin": {"user": "défini localement", "shared": "partagé"},
    "applications": {"any": "toutes"},
    "protocol": {"ike": "IKE", "ipsec": "IPsec"},
}


def _listed(items: list[str]) -> str:
    extra = len(items) - MAX_ITEMS
    text = ", ".join(items[:MAX_ITEMS])
    return f"{text} et {extra} autres" if extra > 0 else text


def _services(value: ServiceSet) -> str:
    """Protocoles et ports de destination."""
    parts: list[str] = []
    for (first, last), _source, (start, end), _icmp in value.boxes.boxes:
        if (first, last) == (0, _LAST_PROTOCOL):
            return "tous"
        name = _PROTOCOLS.get(first, f"protocole {first}")
        if last != first:
            name = f"protocoles {first} à {last}"
        if (start, end) != (0, _LAST_PORT):
            name += f" {start}" if start == end else f" {start}-{end}"
        parts.append(name)
    return _listed(parts) or "aucun"


def describe(fact: str, value: FactValue) -> str:
    """Valeur lisible d'un fait."""
    text: str
    if value is None:
        text = UNKNOWN
    elif isinstance(value, bool):
        text = "oui" if value else "non"
    elif isinstance(value, ServiceSet):
        text = _services(value)
    elif isinstance(value, tuple):
        words = _WORDS.get(fact, {})
        text = _listed([words.get(item, item) for item in value]) or "aucun"
    else:
        text = _WORDS.get(fact, {}).get(str(value), str(value))
    return text[:MAX_VALUE]


def evidence(
    condition: RuleCondition, subject: Subject, facts: Mapping[str, FactValue]
) -> tuple[Evidence, ...]:
    """Faits cités par la condition, sans doublon, et ceux qui les éclairent s'ils sont connus."""
    shown: dict[str, None] = {}
    for comparison in condition.comparisons():
        shown[comparison.fact] = None
        for related in _RELATED.get(comparison.fact, ()):
            if facts.get(related) not in {None, False}:
                shown[related] = None
    labels = LABELS[subject]
    return tuple(
        Evidence(label=labels[name], value=describe(name, facts.get(name)))
        for name in shown
        if name not in _OMITTED
    )
