"""Lignes d'origine et empreinte des faits, pour les formats texte réécrits à l'identique.

Un élément lu dans un texte garde ses lignes d'origine et une empreinte de ses faits : le renderer
réécrit les lignes telles quelles tant que les faits n'ont pas changé, et ne régénère que ce qui a
été modifié (ADR-0018, ADR-0019).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import NirElement

_IGNORED: Final = frozenset({"id", "source_ref", "vendor_extensions"})


def facts(value: JsonValue, labels: Mapping[str, JsonValue]) -> JsonValue:
    """Faits d'un élément sérialisé, identifiants remplacés par leur désignation."""
    if isinstance(value, dict):
        return {k: facts(v, labels) for k, v in value.items() if k not in _IGNORED}
    if isinstance(value, list):
        return [facts(item, labels) for item in value]
    return labels.get(value, value) if isinstance(value, str) else value


def digest_of(value: JsonValue) -> str:
    """Empreinte d'une valeur JSON."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def digest(element: NirElement, labels: Mapping[str, JsonValue]) -> str:
    """Empreinte des faits d'un élément : révèle une modification faite depuis l'import."""
    return digest_of(facts(element.model_dump(mode="json"), labels))


def as_strings(value: object) -> list[str]:
    """Chaînes d'une liste JSON (vide si ``value`` n'en est pas une)."""
    return [str(item) for item in value] if isinstance(value, list) else []


def ranked_lines(value: object) -> list[tuple[int, str]]:
    """Lignes d'origine enregistrées dans une extension : (rang, texte)."""
    found: list[tuple[int, str]] = []
    for item in value if isinstance(value, list) else []:
        match item:
            case [int() as rank, str() as text]:
                found.append((rank, text))
    return found
