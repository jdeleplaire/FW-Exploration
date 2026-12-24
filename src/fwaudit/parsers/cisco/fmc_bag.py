"""Index des éléments d'un export FMC (JSON de l'API REST enregistré dans un fichier, ADR-0018).

Un export réunit autant de réponses de l'API que souhaité, dans un seul document ou une archive.
Tout objet portant ``id`` et ``type`` est indexé, où qu'il se trouve : le même objet figure entier
dans une réponse et en simple référence dans les autres, la version la plus complète est retenue.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Final

from fwaudit.parsers.archive import JsonFile

Json = dict[str, Any]
POLICY: Final = "AccessPolicy"
RULE: Final = "AccessRule"
NAT_POLICY: Final = "FTDNatPolicy"
AUTO_NAT: Final = "FTDAutoNatRule"
MANUAL_NAT: Final = "FTDManualNatRule"
ASSIGNMENT: Final = "PolicyAssignment"
INHERITANCE: Final = "AccessPolicyInheritanceSetting"
_OWNER_RE: Final = re.compile(r"/(?:accesspolicies|ftdnatpolicies)/([^/?]+)")


def text(value: object) -> str:
    """Chaîne, ou chaîne vide si ``value`` n'en est pas une."""
    return value if isinstance(value, str) else ""


def table(value: object) -> Json:
    """Objet JSON, ou objet vide."""
    return value if isinstance(value, dict) else {}


def tables(value: object) -> list[Json]:
    """Objets JSON d'une liste (un objet seul vaut une liste d'un élément)."""
    if isinstance(value, dict):
        return [value]
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


@dataclass
class Item:
    """Élément indexé.

    Attributes:
        value: contenu le plus complet rencontré.
        owner: politique dont l'URL de la réponse fait dépendre l'élément.
        order: rang de première apparition.
    """

    value: Json
    owner: str
    order: int

    @property
    def kind(self) -> str:
        """Type FMC."""
        return text(self.value.get("type"))


@dataclass
class Page:
    """Réponse paginée : nombre annoncé et éléments présents."""

    expected: int = 0
    found: set[str] = field(default_factory=set)


@dataclass
class Bag:
    """Éléments d'un import, par identifiant."""

    items: dict[str, Item] = field(default_factory=dict)
    pages: dict[str, Page] = field(default_factory=dict)

    def fill(self, files: list[JsonFile]) -> None:
        """Indexe tous les documents."""
        for file in files:
            for value, owner in _walk(file.value):
                self._page(value)
                self._add(value, owner)

    def _add(self, value: Json, owner: str) -> None:
        element_id = value.get("id")
        if not isinstance(element_id, str) or not isinstance(value.get("type"), str):
            return
        known = self.items.get(element_id)
        if known is None:
            self.items[element_id] = Item(value, owner, len(self.items))
        elif len(value) > len(known.value):
            known.value, known.owner = value, owner or known.owner
        elif not known.owner and value.get("type") == known.kind:
            known.owner = owner

    def _page(self, value: Json) -> None:
        """Relève le nombre d'éléments annoncé par une réponse paginée."""
        items = tables(value.get("items"))
        count = table(value.get("paging")).get("count")
        if not items or not isinstance(count, int):
            return
        address = text(table(value.get("links")).get("self")).split("?")[0]
        page = self.pages.setdefault(address or text(items[0].get("type")), Page())
        page.expected = max(page.expected, count)
        page.found.update(text(item.get("id")) for item in items)

    def of(self, *kinds: str) -> list[Item]:
        """Éléments d'un type, dans l'ordre du fichier."""
        found = [item for item in self.items.values() if item.kind in kinds]
        return sorted(found, key=lambda item: item.order)

    def get(self, reference: Json) -> Json:
        """Définition de l'élément cité, ou la référence elle-même."""
        known = self.items.get(text(reference.get("id")))
        return known.value if known is not None else reference

    def incomplete(self) -> list[str]:
        """Réponses paginées dont il manque des pages."""
        return [
            f"{name} : {len(page.found)} élément(s) sur {page.expected}"
            for name, page in self.pages.items()
            if len(page.found) < page.expected
        ]


def _walk(document: Any) -> Iterator[tuple[Json, str]]:
    """Objets JSON d'un document, dans l'ordre, avec la politique dont ils dépendent."""
    pending: list[tuple[Any, str]] = [(document, "")]
    while pending:
        value, owner = pending.pop()
        if isinstance(value, dict):
            match = _OWNER_RE.search(text(table(value.get("links")).get("self")))
            owner = match[1] if match else owner
            yield value, owner
            pending.extend((child, owner) for child in reversed(value.values()))
        elif isinstance(value, list):
            pending.extend((child, owner) for child in reversed(value))
