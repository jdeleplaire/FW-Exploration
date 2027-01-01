"""Équivalence sémantique de deux documents NIR.

Sert aux tests aller-retour ``natif → NIR → natif → NIR`` : deux documents sont équivalents si
leurs formes normalisées sont égales. La normalisation :

* ignore les métadonnées d'import et tous les ``source_ref`` ;
* rend la casse des noms non significative ;
* trie les membres de groupes, les étiquettes et les collections d'éléments sans ordre
  (objets, zones, bases de règles…) ; **l'ordre des règles reste significatif** ;
* remplace chaque objet adresse ou service par l'extension canonique de l'ensemble qu'il
  désigne (``192.0.2.0/24`` et la plage ``192.0.2.0-192.0.2.255`` sont équivalents).
"""

from __future__ import annotations

from typing import Any

from fwaudit.model.document import NirDocument, iter_elements
from fwaudit.model.objects import AddressObject, ServiceObject

ORDERED_KEYS = frozenset({"rules", "path", "config_path"})
CANONICALIZED_FIELDS = (
    "kind",
    "value",
    "value_end",
    "protocol",
    "source_ports",
    "destination_ports",
    "icmp_type",
    "icmp_code",
)


def _canonical_objects(document: NirDocument) -> dict[str, str]:
    """Extension canonique de chaque objet adresse ou service, par identifiant."""
    canonical: dict[str, str] = {}
    for element in iter_elements(document):
        if isinstance(element, AddressObject):
            value = element.to_set()
            canonical[element.id] = repr(
                (value.v4.intervals, value.v6.intervals, sorted(value.opaque), value.is_any)
            )
        elif isinstance(element, ServiceObject):
            boxes = element.to_set().boxes
            canonical[element.id] = repr(sorted(boxes.boxes))
    return canonical


def _normalize(value: Any, key: str, canonical: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return _normalize_dict(value, canonical)
    if isinstance(value, list):
        items = [_normalize(item, key, canonical) for item in value]
        if key in ORDERED_KEYS:
            return items
        return sorted(items, key=repr)
    if key == "name" and isinstance(value, str):
        return value.casefold()
    return value


def _normalize_dict(value: dict[str, Any], canonical: dict[str, str]) -> dict[str, Any]:
    result = {
        # Clés triées : le tri des listes, par ``repr``, ne doit pas dépendre de leur ordre.
        key: _normalize(item, key, canonical)
        for key, item in sorted(value.items())
        if key != "source_ref"
    }
    ident = value.get("id")
    if isinstance(ident, str) and ident in canonical:
        for field in CANONICALIZED_FIELDS:
            result.pop(field, None)
        result["extension"] = canonical[ident]
    return result


def normalized(document: NirDocument) -> Any:
    """Forme normalisée d'un document, comparable par égalité."""
    data = document.model_dump(mode="json")
    data.pop("meta")
    return _normalize(data, "", _canonical_objects(document))


def nir_equivalent(left: NirDocument, right: NirDocument) -> bool:
    """Vrai si les deux documents sont sémantiquement équivalents."""
    return bool(normalized(left) == normalized(right))
