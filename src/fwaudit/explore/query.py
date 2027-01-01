"""Requêtes sur l'index du modèle neutre : filtres, recherche, usages, pagination.

Toutes les valeurs viennent de l'utilisateur et passent en paramètres liés ; les noms de champs
viennent des vues déclarées, jamais de la requête.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import batched
from typing import Any, Final

from sqlalchemy import (
    ColumnElement,
    Select,
    SQLColumnExpression,
    String,
    and_,
    case,
    column,
    exists,
    false,
    func,
    literal,
    or_,
    select,
    true,
)
from sqlalchemy.orm import Session, aliased

from fwaudit.audit import vendor_hints
from fwaudit.db.models import AddressRangeRow, ElementRow, ReferenceRow
from fwaudit.editing.layers import REMOVED
from fwaudit.explore.views import CLAIMED_SECTIONS, VIEWS, Column, Filter, View

PAGE_SIZE: Final = 100
MAX_PAGE: Final = 100_000
VALUE_MAX: Final = 200
USAGE_MAX: Final = 200
#: Références qui ne transmettent pas un usage : une interface cite sa zone, et l'inverse.
_NOT_TRANSITIVE: Final = "interface"
_ID: Final = re.compile(r"^[a-z_]+-[0-9a-f]{24}$")
_NAMES_BATCH: Final = 900


@dataclass(frozen=True, slots=True)
class Criteria:
    """Ce que l'utilisateur demande.

    Attributes:
        search: recherche globale (nom, adresse IP, objet utilisé, étiquette, texte).
        filters: valeur par colonne.
        page: page demandée.
    """

    search: str = ""
    filters: Mapping[str, str] = field(default_factory=dict)
    page: int = 1

    @classmethod
    def parse(cls, view: View, params: Mapping[str, str]) -> Criteria:
        """Lit les paramètres d'URL connus de la vue ; les autres sont ignorés."""
        filters: dict[str, str] = {}
        for item in view.columns:
            value = params.get(f"f_{item.key}", "").strip()[:VALUE_MAX]
            if value and item.kind is not Filter.NONE and _acceptable(item, value):
                filters[item.key] = value
        raw = params.get("page", "1")
        page = int(raw) if raw.isascii() and raw.isdecimal() and len(raw) < len("9999999") else 1
        return cls(params.get("q", "").strip()[:VALUE_MAX], filters, min(max(page, 1), MAX_PAGE))

    def params(self, page: int = 1) -> dict[str, str]:
        """Paramètres d'URL équivalents."""
        found = {f"f_{key}": value for key, value in self.filters.items()}
        if self.search:
            found["q"] = self.search
        if page > 1:
            found["page"] = str(page)
        return found


def _acceptable(item: Column, value: str) -> bool:
    if item.kind is Filter.CHOICE:
        return value in item.choices
    return item.kind is not Filter.FLAG or value in {"yes", "no"}


@dataclass(frozen=True, slots=True)
class Page:
    """Page de résultats.

    Attributes:
        rows: éléments.
        total: nombre d'éléments correspondants.
        page: numéro de la page.
        positions: rang de chaque règle dans son contexte, par identifiant.
        names: nom des éléments cités, par identifiant.
    """

    rows: list[ElementRow]
    total: int
    page: int
    positions: dict[str, int]
    names: dict[str, str]

    @property
    def pages(self) -> int:
        """Nombre de pages, une au moins."""
        return max(1, -(-self.total // PAGE_SIZE))


@dataclass(frozen=True, slots=True)
class Usage:
    """Élément qui en utilise un autre.

    Attributes:
        row: élément utilisateur.
        direct: usage direct ; sinon par l'intermédiaire d'un groupe.
    """

    row: ElementRow
    direct: bool


def parse_address(text: str) -> tuple[int, str, str] | None:
    """Famille et bornes d'une adresse ou d'un réseau saisi, dans la forme de l'index."""
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    first, last = int(network.network_address), int(network.broadcast_address)
    return network.version, f"{first:032x}", f"{last:032x}"


def _contains(target: SQLColumnExpression[Any], text: str) -> ColumnElement[bool]:
    return target.contains(text, autoescape=True)


class Explorer:
    """Lecture de l'index d'un import.

    L'autorisation sur le projet de l'import est vérifiée par l'appelant, avant toute lecture.

    Args:
        session: session de base de la requête.
        import_id: import consulté.
    """

    def __init__(self, session: Session, import_id: int) -> None:
        """Mémorise la session et l'import."""
        self._db = session
        self._import = import_id

    # --- Pages ------------------------------------------------------------------------------

    def page(self, view: View, criteria: Criteria) -> Page:
        """Page d'une vue, filtrée."""
        where = and_(
            self._scope(view),
            self._search(criteria.search),
            *(
                self._filter(item, criteria.filters[item.key])
                for item in view.columns
                if item.key in criteria.filters
            ),
        )
        total = self._db.scalar(select(func.count()).select_from(ElementRow).where(where)) or 0
        number = min(criteria.page, max(1, -(-total // PAGE_SIZE)))
        order = (ElementRow.seq,) if view.ordered else (ElementRow.name_key, ElementRow.seq)
        rows = list(
            self._db.scalars(
                select(ElementRow)
                .where(where)
                .order_by(*order)
                .limit(PAGE_SIZE)
                .offset((number - 1) * PAGE_SIZE)
            )
        )
        positions = self._positions(rows) if view.ordered else {}
        return Page(rows, total, number, positions, self.names(r.data for r in rows))

    def counts(self, search: str) -> dict[str, int]:
        """Nombre d'éléments par vue pour une recherche globale."""
        # Le nom ne départage que les sections : le reste est compté par nature.
        section = case((ElementRow.kind == "section", ElementRow.name), else_="")
        stmt = (
            select(ElementRow.kind, section, func.count())
            .where(ElementRow.import_id == self._import, self._search(search))
            .group_by(ElementRow.kind, section)
        )
        found: Counter[str] = Counter()
        for kind, name, count in self._db.execute(stmt):
            for view in VIEWS:
                if kind in view.kinds and (kind != "section" or _claims(view, name)):
                    found[view.key] += count
        return dict(found)

    def indexed(self) -> bool:
        """Faux pour un import antérieur à l'index, à réimporter."""
        stmt = select(exists().where(ElementRow.import_id == self._import))
        return bool(self._db.scalar(stmt))

    def contexts(self) -> list[str]:
        """Contextes de l'import, ``équipement / vsys``."""
        label = _context_label()
        stmt = (
            select(label)
            .where(ElementRow.import_id == self._import)
            .group_by(label)
            .order_by(func.min(ElementRow.seq))
        )
        return list(self._db.scalars(stmt))

    # --- Éléments ---------------------------------------------------------------------------

    def element(self, element_id: str) -> ElementRow | None:
        """Élément ``element_id`` de cet import."""
        return self._db.scalar(
            select(ElementRow).where(
                ElementRow.import_id == self._import,
                ElementRow.element_id == element_id,
                ElementRow.kind != REMOVED,
            )
        )

    def usages(self, element_id: str) -> tuple[list[Usage], int]:
        """Éléments qui utilisent ``element_id``, directement ou par un groupe, et leur nombre."""
        direct = select(ReferenceRow.source_id).where(
            ReferenceRow.import_id == self._import, ReferenceRow.target_id == element_id
        )
        where = and_(
            ElementRow.import_id == self._import,
            ElementRow.element_id != element_id,
            or_(
                ElementRow.element_id.in_(direct),
                ElementRow.element_id.in_(self._users_of(ElementRow.element_id == element_id)),
            ),
        )
        total = self._db.scalar(select(func.count()).select_from(ElementRow).where(where)) or 0
        order = (ElementRow.element_id.in_(direct).desc(), ElementRow.seq)
        rows = self._db.execute(
            select(ElementRow, ElementRow.element_id.in_(direct))
            .where(where)
            .order_by(*order)
            .limit(USAGE_MAX)
        )
        return [Usage(row, bool(is_direct)) for row, is_direct in rows], total

    def names(self, documents: Iterable[Any]) -> dict[str, str]:
        """Nom affiché des éléments cités par ``documents`` ; un élément non résolu est signalé."""
        wanted = sorted({text for data in documents for text in _identifiers(data)})
        found: dict[str, str] = {}
        for batch in batched(wanted, _NAMES_BATCH, strict=False):
            extensions = func.json_extract(ElementRow.data, "$.vendor_extensions")
            stmt = select(ElementRow.element_id, ElementRow.name, extensions).where(
                ElementRow.import_id == self._import, ElementRow.element_id.in_(batch)
            )
            for element_id, name, raw in self._db.execute(stmt):
                unresolved = vendor_hints.origin(json.loads(raw or "{}")) == "unresolved"
                found[element_id] = f"{name} (non résolu)" if unresolved else name
        return found

    # --- Conditions -------------------------------------------------------------------------

    def _scope(self, view: View) -> ColumnElement[bool]:
        """Éléments de la vue."""
        kinds: ColumnElement[bool] = ElementRow.kind.in_(view.kinds)
        if "section" in view.kinds:
            mine: ColumnElement[bool] = or_(
                false(),
                *(ElementRow.name.startswith(p, autoescape=True) for p in view.sections),
            )
            if not view.sections:
                mine = and_(
                    *(~ElementRow.name.startswith(p, autoescape=True) for p in CLAIMED_SECTIONS)
                )
            kinds = and_(kinds, or_(ElementRow.kind != "section", mine))
        return and_(ElementRow.import_id == self._import, kinds)

    def _search(self, text: str) -> ColumnElement[bool]:
        """Recherche globale : contenu de l'élément, ou élément utilisé qui correspond."""
        if not text:
            return true()
        address = self._covering(text)
        if address is not None:
            return or_(
                ElementRow.element_id.in_(self._users_of(address)),
                _contains(ElementRow.search, text.casefold()),
            )
        needle = text.casefold()
        named = _contains(ElementRow.name_key, needle)
        return or_(
            _contains(ElementRow.search, needle), ElementRow.element_id.in_(self._users_of(named))
        )

    def _filter(self, item: Column, value: str) -> ColumnElement[bool]:
        """Condition d'une colonne."""
        conditions: dict[Filter, Callable[[], ColumnElement[bool]]] = {
            Filter.NAME: lambda: _contains(ElementRow.name_key, value.casefold()),
            Filter.CONTEXT: lambda: _context_label() == value,
            Filter.REFS: lambda: self._refers(item.path, value),
            Filter.ADDRESS: lambda: self._address(value),
            Filter.FLAG: lambda: ElementRow.enabled.is_(value == "yes"),
            Filter.CHOICE: lambda: _choice(item, value),
            Filter.TEXT: lambda: _json_text(item.path, value),
        }
        return conditions[item.kind]()

    def _address(self, value: str) -> ColumnElement[bool]:
        """Objet adresse dont le texte contient ``value``, ou qui couvre cette adresse."""
        text = or_(_json_text("value", value), _json_text("source", value))
        covering = self._covering(value)
        return text if covering is None else or_(text, covering)

    def _covering(self, text: str) -> ColumnElement[bool] | None:
        """Objets dont une adresse est dans ``text``, si c'est une adresse ou un réseau."""
        parsed = parse_address(text)
        if parsed is None:
            return None
        family, first, last = parsed
        return ElementRow.element_id.in_(
            select(AddressRangeRow.element_id).where(
                AddressRangeRow.import_id == self._import,
                AddressRangeRow.family == family,
                AddressRangeRow.first <= last,
                AddressRangeRow.last >= first,
            )
        )

    def _users_of(self, seed: ColumnElement[bool]) -> Select[tuple[str]]:
        """Éléments qui satisfont ``seed`` et ceux qui les utilisent, de proche en proche."""
        # L'import est porté par la récursion : SQLite part ainsi des éléments trouvés et lit les
        # références par leur cible, au lieu de relire celles de tout l'import à chaque pas.
        users = (
            select(ElementRow.import_id.label("import_id"), ElementRow.element_id.label("id"))
            .where(ElementRow.import_id == self._import, seed)
            .cte("users", recursive=True)
        )
        users = users.union(
            select(users.c.import_id, ReferenceRow.source_id).where(
                ReferenceRow.import_id == users.c.import_id,
                ReferenceRow.target_id == users.c.id,
                ReferenceRow.kind != _NOT_TRANSITIVE,
            )
        )
        return select(users.c.id)

    def _refers(self, path: str, value: str) -> ColumnElement[bool]:
        """Champ ``path`` qui cite un élément nommé ``value``, ou qui contient cette adresse.

        Un nom est cherché parmi les éléments cités, tels qu'affichés ; une adresse l'est aussi
        dans les groupes, leur contenu n'étant pas affiché.
        """
        needle = value.casefold()
        covering = self._covering(value)
        if covering is not None:
            return _cites(path, self._users_of(covering))
        # Liste indépendante de la ligne : calculée une seule fois pour tout le tableau.
        target = aliased(ElementRow)
        named = select(target.element_id).where(
            target.import_id == self._import, _contains(target.name_key, needle)
        )
        cited = _cites(path, named)
        # « any » est une valeur du champ, pas un élément.
        return or_(cited, func.json_extract(ElementRow.data, f"$.{path}") == needle)

    def _positions(self, rows: list[ElementRow]) -> dict[str, int]:
        """Rang des règles affichées dans leur contexte, règles filtrées comprises."""
        if not rows:
            return {}
        rank = func.row_number().over(
            partition_by=(ElementRow.device, ElementRow.context), order_by=ElementRow.seq
        )
        ranked = (
            select(ElementRow.element_id.label("id"), rank.label("rank"))
            .where(ElementRow.import_id == self._import, ElementRow.kind == rows[0].kind)
            .subquery()
        )
        stmt = select(ranked).where(ranked.c.id.in_([r.element_id for r in rows]))
        return {element_id: position for element_id, position in self._db.execute(stmt)}


def _claims(view: View, section: str) -> bool:
    """Vrai si la vue montre la section nommée ``section``."""
    if view.sections:
        return section.startswith(view.sections)
    return not section.startswith(CLAIMED_SECTIONS)


def _context_label() -> ColumnElement[str]:
    return ElementRow.device + literal(" / ") + ElementRow.context


def _each(path: str) -> Any:
    """Valeurs d'un champ JSON, liste ou valeur seule, en lignes."""
    return func.json_each(ElementRow.data, f"$.{path}").table_valued(
        column("value", String), joins_implicitly=True
    )


def _cites(path: str, targets: Select[Any]) -> ColumnElement[bool]:
    """Champ dont une valeur est l'un des identifiants ``targets``."""
    item = _each(path)
    return exists(select(literal(1)).select_from(item).where(item.c.value.in_(targets)))


def _json_text(path: str, value: str) -> ColumnElement[bool]:
    """Champ texte, ou liste de textes, dont une valeur contient ``value`` (casse ignorée)."""
    item = _each(path)
    return exists(
        select(literal(1))
        .select_from(item)
        .where(_contains(func.lower(item.c.value), value.lower()))
    )


def _choice(item: Column, value: str) -> ColumnElement[bool]:
    """Condition d'une colonne à valeurs fixes."""
    columns: dict[str, ColumnElement[Any]] = {
        "stage": ElementRow.stage.expression,
        "action": ElementRow.action.expression,
        "origin": ElementRow.origin_level.expression,
    }
    if item.key in columns:
        return columns[item.key] == value
    if item.key == "log":
        start = func.json_extract(ElementRow.data, "$.log.at_start") == 1
        end = func.json_extract(ElementRow.data, "$.log.at_end") == 1
        return {"start": start, "end": end}.get(value, and_(~start, ~end))
    if item.key == "hits":
        count = func.json_extract(ElementRow.data, "$.hits.count")
        return {"used": count > 0, "unused": count == 0}.get(value, count.is_(None))
    return func.json_extract(ElementRow.data, f"$.{item.path}") == value


def _identifiers(value: Any) -> Iterator[str]:
    """Identifiants d'éléments présents dans une valeur JSON."""
    if isinstance(value, dict):
        for item in value.values():
            yield from _identifiers(item)
    elif isinstance(value, list):
        for item in value:
            yield from _identifiers(item)
    elif isinstance(value, str) and _ID.match(value):
        yield value
