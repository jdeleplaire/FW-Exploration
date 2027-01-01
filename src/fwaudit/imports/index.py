"""Index SQLite du modèle neutre : éléments, références et plages d'adresses en lignes.

Le document JSON de l'import fait foi ; l'index en est dérivé et se reconstruit entièrement. Il sert
aux tableaux, à la recherche et à « où est utilisé cet objet ? », paginés côté serveur.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import batched
from typing import Any, Final

from sqlalchemy import delete, insert
from sqlalchemy.orm import Session

from fwaudit.db.models import AddressRangeRow, ElementRow, ReferenceRow
from fwaudit.model.base import NirElement
from fwaudit.model.document import NirDocument, iter_elements
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressObject
from fwaudit.model.policy import Context, NatRulebase, Rulebase

BATCH: Final = 1000
#: Conteneurs de règles et contexte : leurs éléments sont indexés un par un, pas eux.
_CONTAINERS: Final = (Context, NatRulebase, Rulebase)
#: Texte cherchable d'un élément au plus ; le détail reste dans ``data``.
SEARCH_MAX: Final = 20_000
#: Champs internes, sans intérêt pour une recherche.
_NOT_SEARCHED: Final = frozenset(
    {
        "id",
        "source_ref",
        "config_path",
        "vendor_extensions",
        "origin",
        "value_origins",
        "overridden_by",
    }
)


def kind_of(element_id: str) -> str:
    """Nature d'un élément, portée par son identifiant (``rule``, ``address``…)."""
    return element_id.rpartition("-")[0]


def _strings(value: Any) -> Iterator[str]:
    """Textes et nombres contenus dans une valeur JSON, références exclues."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key not in _NOT_SEARCHED and not key.endswith(("_id", "_ids")):
                yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)):
        yield str(value)


def _element_rows(import_id: int, document: NirDocument) -> Iterator[dict[str, Any]]:
    """Lignes des éléments, dans l'ordre du document."""
    seq = 0
    for device in document.devices:
        for context in device.contexts:
            for element in iter_elements(context):
                if isinstance(element, _CONTAINERS):
                    continue
                seq += 1
                place = Place(device.name, context.name, context.id)
                yield element_row(import_id, seq, place, element)


@dataclass(frozen=True, slots=True)
class Place:
    """Contexte d'un élément.

    Attributes:
        device: nom de l'équipement.
        context: nom du contexte.
        context_id: identifiant du contexte ; deux équipements peuvent porter le même nom.
    """

    device: str
    context: str
    context_id: str


def element_row(import_id: int, seq: int, place: Place, element: NirElement) -> dict[str, Any]:
    """Ligne d'index d'un élément."""
    data = element.model_dump(mode="json")
    origin = element.origin
    return {
        "import_id": import_id,
        "seq": seq,
        "element_id": element.id,
        "kind": kind_of(element.id),
        "device": place.device,
        "context": place.context,
        "context_id": place.context_id,
        "name": element.name,
        "name_key": element.name.casefold(),
        "stage": data.get("stage"),
        "origin_level": origin.level.value if origin is not None else None,
        "origin_name": origin.name if origin is not None else None,
        "enabled": data.get("enabled"),
        "action": data.get("action"),
        "search": " ".join(_strings(data)).casefold()[:SEARCH_MAX],
        "data": data,
    }


def _reference_rows(import_id: int, document: NirDocument) -> Iterator[dict[str, Any]]:
    for context in document.contexts():
        for source, kind, target in dict.fromkeys(ContextIndex(context).references()):
            yield {
                "import_id": import_id,
                "source_id": source,
                "target_id": target,
                "kind": kind,
            }


def _range_rows(import_id: int, document: NirDocument) -> Iterator[dict[str, Any]]:
    for context in document.contexts():
        for address in context.addresses:
            yield from address_ranges(import_id, address)


def address_ranges(import_id: int, address: AddressObject) -> Iterator[dict[str, Any]]:
    """Plages exactes ; FQDN et masques non contigus n'en ont pas."""
    covered = address.to_set()
    for family, intervals in ((4, covered.v4.intervals), (6, covered.v6.intervals)):
        for first, last in intervals:
            yield {
                "import_id": import_id,
                "element_id": address.id,
                "family": family,
                "first": f"{first:032x}",
                "last": f"{last:032x}",
            }


@dataclass(frozen=True)
class ModelIndex:
    """Lignes d'index d'un import, prêtes à écrire.

    Attributes:
        import_id: import indexé.
        elements: lignes des éléments.
        references: lignes des références.
        ranges: lignes des plages d'adresses.
    """

    import_id: int
    elements: list[dict[str, Any]]
    references: list[dict[str, Any]]
    ranges: list[dict[str, Any]]

    @classmethod
    def of(cls, import_id: int, document: NirDocument) -> ModelIndex:
        """Calcule l'index ; à appeler hors transaction, le calcul pouvant durer."""
        return cls(
            import_id,
            list(_element_rows(import_id, document)),
            list(_reference_rows(import_id, document)),
            list(_range_rows(import_id, document)),
        )

    def store(self, session: Session) -> None:
        """Remplace l'index enregistré de l'import."""
        for table, rows in (
            (ElementRow, self.elements),
            (ReferenceRow, self.references),
            (AddressRangeRow, self.ranges),
        ):
            session.execute(delete(table).where(table.import_id == self.import_id))
            for batch in batched(rows, BATCH, strict=False):
                session.execute(insert(table), list(batch))
