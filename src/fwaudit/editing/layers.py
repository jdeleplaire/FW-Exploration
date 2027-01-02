"""Bases de règles modifiables d'un import, et ordre de leurs règles.

Une règle Panorama figure dans chaque pare-feu du device group : ses exemplaires partagent une même
clé et se modifient ensemble. Sur un pare-feu, une base ne concerne que son vsys.
"""

from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.orm import Session

from fwaudit.db.models import ElementRow, RuleEditRow
from fwaudit.model.base import OriginLevel, make_id
from fwaudit.model.policy import Stage

RULE = "rule"
#: Nature d'une règle supprimée dans une copie : elle garde sa place, pour l'annulation.
REMOVED = "removed"


@dataclass(frozen=True, slots=True)
class Layer:
    """Base de règles d'un niveau de configuration.

    Attributes:
        stage: étape d'évaluation.
        level: niveau qui définit les règles.
        name: nom du device group ou du vsys.
        context_id: contexte, pour un pare-feu ; ``None`` pour Panorama.
    """

    stage: str
    level: str
    name: str | None
    context_id: str | None

    def key(self, rule_name: str) -> str:
        """Clé d'une règle de l'import d'origine, commune à tous ses exemplaires."""
        scope = "/".join((self.stage, self.level, self.name or "", self.context_id or ""))
        return make_id("key", scope, rule_name)

    def where(self, import_id: int) -> ColumnElement[bool]:
        """Règles de cette base dans un import, supprimées comprises."""
        conditions = [
            ElementRow.import_id == import_id,
            ElementRow.kind.in_((RULE, REMOVED)),
            ElementRow.stage == self.stage,
            ElementRow.origin_level == self.level,
            ElementRow.origin_name.is_(None)
            if self.name is None
            else ElementRow.origin_name == self.name,
        ]
        if self.context_id is not None:
            conditions.append(ElementRow.context_id == self.context_id)
        return and_(*conditions)

    def dump(self) -> dict[str, Any]:
        """Forme enregistrée."""
        return {
            "stage": self.stage,
            "level": self.level,
            "name": self.name,
            "context_id": self.context_id,
        }


def refusal(row: ElementRow, *, managed: bool) -> str | None:
    """Raison pour laquelle une règle n'est pas modifiable ici, ou ``None``."""
    if row.stage == Stage.DEFAULT.value:
        return "Les règles par défaut ne sont pas modifiables ici."
    origin = row.data.get("origin") or {}
    if not managed and origin.get("pushed"):
        return (
            "Règle poussée par Panorama : à modifier sur Panorama, dont il faut importer l'export."
        )
    if managed and not origin.get("pushed"):
        return (
            "Règle propre au pare-feu : à modifier depuis l'import de sa seule configuration, "
            "et non de celle de Panorama."
        )
    if origin.get("level") not in {
        OriginLevel.VSYS.value,
        OriginLevel.SHARED.value,
        OriginLevel.DEVICE_GROUP.value,
    }:
        return "Niveau de configuration inconnu : règle non modifiable."
    return None


def layer_of(row: ElementRow, *, managed: bool) -> Layer:
    """Base d'une règle."""
    return Layer(
        str(row.stage), str(row.origin_level), row.origin_name, None if managed else row.context_id
    )


@dataclass(frozen=True, slots=True)
class Member:
    """Exemplaire d'une règle dans un contexte.

    Attributes:
        key: clé de la règle.
        name: nom dans l'import d'origine.
        element_id: identifiant.
        context_id: contexte.
        device: nom de l'équipement.
        context: nom du contexte.
        rank: ligne du fichier puis rang dans le document.
    """

    key: str
    name: str
    element_id: str
    context_id: str
    device: str
    context: str
    rank: tuple[int, int]


def members(session: Session, base_id: int, layer: Layer) -> list[Member]:
    """Règles de l'import d'origine dans cette base, dans l'ordre du document."""
    line = func.json_extract(ElementRow.data, "$.source_ref.line_start")
    stmt = (
        select(
            ElementRow.name,
            ElementRow.element_id,
            ElementRow.context_id,
            ElementRow.device,
            ElementRow.context,
            line,
            ElementRow.seq,
        )
        .where(layer.where(base_id))
        .order_by(ElementRow.seq)
    )
    return [
        Member(
            layer.key(name), name, element_id, str(context_id), device, context, (start or 0, seq)
        )
        for name, element_id, context_id, device, context, start, seq in session.execute(stmt)
    ]


def merged_order(found: Iterable[Member]) -> list[str]:
    """Ordre unique des règles, compatible avec celui de chaque contexte.

    Une règle ciblée n'est que dans certains pare-feu : aucun n'a forcément toute la base.
    """
    rank: dict[str, tuple[int, int]] = {}
    following: dict[str, set[str]] = defaultdict(set)
    waiting: dict[str, int] = defaultdict(int)
    previous: dict[str, str] = {}
    for member in found:
        rank.setdefault(member.key, member.rank)
        before = previous.get(member.context_id)
        if before is not None and member.key not in following[before]:
            following[before].add(member.key)
            waiting[member.key] += 1
        previous[member.context_id] = member.key
    ready = [(position, key) for key, position in rank.items() if not waiting[key]]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        _, key = heapq.heappop(ready)
        order.append(key)
        for after in following[key]:
            waiting[after] -= 1
            if not waiting[after]:
                heapq.heappush(ready, (rank[after], after))
    return order


def replay(order: Sequence[str], edits: Iterable[RuleEditRow]) -> list[str]:
    """Ordre après créations et déplacements ; une règle supprimée garde sa place."""
    current = list(order)
    for edit in edits:
        if edit.anchor_key is None:
            continue
        if edit.kind == "move":
            current.remove(edit.rule_key)
        current.insert(current.index(edit.anchor_key) + bool(edit.anchor_after), edit.rule_key)
    return current


def created_id(context_id: str, key: str) -> str:
    """Identifiant, dans un contexte, d'une règle créée dans une copie."""
    return make_id(RULE, f"{context_id}/copie", key)


def by_key(found: Iterable[Member]) -> Mapping[str, list[Member]]:
    """Exemplaires de chaque règle."""
    grouped: dict[str, list[Member]] = defaultdict(list)
    for member in found:
        grouped[member.key].append(member)
    return grouped
