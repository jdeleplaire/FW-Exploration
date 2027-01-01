"""État d'une copie de travail dans l'index : lecture et écriture des règles, ordre, ajouts.

L'import d'origine et la liste des modifications font foi ; les lignes de la copie en découlent et
servent aux tableaux, à la recherche et à l'analyse, comme celles d'un import.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from itertools import batched
from typing import Any, Final

from sqlalchemy import delete, func, insert, literal, select, update
from sqlalchemy.orm import Session

from fwaudit.core.errors import ValidationError
from fwaudit.db.models import (
    AddressRangeRow,
    ConfigImportRow,
    ElementRow,
    ReferenceRow,
    RuleEditRow,
)
from fwaudit.editing.layers import (
    REMOVED,
    RULE,
    Layer,
    Member,
    by_key,
    created_id,
    members,
    merged_order,
    replay,
)
from fwaudit.imports.index import Place, address_ranges, element_row
from fwaudit.model.base import NirElement, Origin, OriginLevel
from fwaudit.model.draft import RuleDraft
from fwaudit.model.index import rule_references
from fwaudit.model.objects import AddressObject
from fwaudit.model.policy import Action, SecurityRule, Stage
from fwaudit.parsers.paloalto.naming import (
    KINDS,
    KnownNames,
    Resolution,
    describe,
    names_cited,
    resolve,
)

_BATCH: Final = 500
_COPIED: Final = (ElementRow, ReferenceRow, AddressRangeRow)


def copy_index(session: Session, source: int, target: int) -> None:
    """Recopie les lignes d'index d'un import dans une copie de travail."""
    for table in _COPIED:
        columns = [c for c in table.__table__.columns if c.name not in {"id", "import_id"}]
        session.execute(
            insert(table).from_select(
                ["import_id", *(c.name for c in columns)],
                select(literal(target), *columns).where(table.import_id == source),
            )
        )


@dataclass(frozen=True, slots=True)
class RuleRef:
    """Règle d'une copie, tous exemplaires confondus.

    Attributes:
        layer: base de règles.
        key: clé.
        base_name: nom dans l'import d'origine, ``None`` pour une règle créée.
    """

    layer: Layer
    key: str
    base_name: str | None

    @classmethod
    def of(cls, edit: RuleEditRow) -> RuleRef:
        """Règle visée par une modification."""
        return cls(Layer(**edit.layer), edit.rule_key, edit.base_name)


@dataclass
class CopyStore:
    """Lecture et écriture d'une copie de travail.

    Attributes:
        session: session de base.
        copy: copie de travail.
        managed: l'import est un export Panorama.
    """

    session: Session
    copy: ConfigImportRow
    managed: bool
    _members: dict[Layer, list[Member]] = field(default_factory=dict)
    _grouped: dict[Layer, dict[str, list[Member]]] = field(default_factory=dict)
    _edits: list[RuleEditRow] | None = None

    @property
    def base_id(self) -> int:
        """Import d'origine."""
        if self.copy.base_id is None:  # pragma: no cover - garanti par l'appelant
            raise ValueError("pas une copie de travail")
        return self.copy.base_id

    # --- Lecture ------------------------------------------------------------------------------

    def members(self, layer: Layer) -> list[Member]:
        """Règles d'origine de la base."""
        if layer not in self._members:
            self._members[layer] = members(self.session, self.base_id, layer)
            self._grouped[layer] = dict(by_key(self._members[layer]))
        return self._members[layer]

    def exemplars(self, ref: RuleRef) -> list[Member]:
        """Place de la règle dans chaque contexte qui la porte, ou doit la porter."""
        found = self.members(ref.layer)
        if ref.base_name is not None:
            return self._grouped[ref.layer][ref.key]
        contexts = {m.context_id: m for m in found}
        return [
            Member(ref.key, "", created_id(c, ref.key), c, m.device, m.context, m.rank)
            for c, m in contexts.items()
        ]

    def element(self, import_id: int, element_id: str) -> ElementRow | None:
        """Élément d'un import ou d'une copie."""
        return self.session.scalar(
            select(ElementRow).where(
                ElementRow.import_id == import_id, ElementRow.element_id == element_id
            )
        )

    def edits(self, layer: Layer | None = None) -> list[RuleEditRow]:
        """Modifications en vigueur, dans l'ordre."""
        if self._edits is None:
            stmt = (
                select(RuleEditRow)
                .where(RuleEditRow.import_id == self.copy.id, RuleEditRow.undone_at.is_(None))
                .order_by(RuleEditRow.id)
            )
            self._edits = list(self.session.scalars(stmt))
        if layer is None:
            return list(self._edits)
        wanted = layer.dump()
        return [e for e in self._edits if e.layer == wanted]

    def record(self, edit: RuleEditRow) -> None:
        """Ajoute une modification à l'historique."""
        edits = self.edits()
        self.session.add(edit)
        self.session.flush()
        self._edits = [*edits, edit]

    def undo(self, edits: Iterable[RuleEditRow], when: datetime, user_id: int | None) -> None:
        """Marque des modifications comme annulées."""
        for edit in edits:
            edit.undone_at = when
            edit.undone_by = user_id
        self.session.flush()
        self._edits = None

    def current(self, ref: RuleRef) -> RuleDraft | None:
        """Règle dans son état actuel ; ``None`` si elle est supprimée."""
        return self.state(ref, self.edits())

    def describe(self, row: ElementRow) -> RuleDraft:
        """Règle par noms."""
        rule = SecurityRule.model_validate(row.data)
        cited = {target for _, _, target in rule_references(rule)}
        names: dict[str, str] = {}
        profile = func.json_extract(ElementRow.data, "$.profile_type")
        for batch in batched(sorted(cited), _BATCH, strict=False):
            stmt = select(ElementRow.element_id, ElementRow.name, ElementRow.kind, profile).where(
                ElementRow.import_id == row.import_id, ElementRow.element_id.in_(batch)
            )
            for element_id, name, kind, profile_type in self.session.execute(stmt):
                names[element_id] = f"{profile_type}/{name}" if kind == "profile" else name
        return describe(rule, names)

    def base_draft(self, ref: RuleRef) -> RuleDraft | None:
        """Règle telle qu'importée, ``None`` si elle a été créée dans la copie."""
        if ref.base_name is None:
            return None
        row = self.element(self.base_id, self.exemplars(ref)[0].element_id)
        return None if row is None else self.describe(row)

    def state(self, ref: RuleRef, edits: Iterable[RuleEditRow]) -> RuleDraft | None:
        """Règle après les modifications ``edits`` ; ``None`` si elle n'existe pas ou plus."""
        current = self.base_draft(ref)
        for edit in edits:
            if edit.rule_key == ref.key and edit.kind != "move":
                current = None if edit.after is None else RuleDraft.model_validate(edit.after)
        return current

    def original_order(self, layer: Layer) -> list[str]:
        """Ordre de la base dans l'import."""
        return merged_order(self.members(layer))

    def order(self, layer: Layer) -> list[str]:
        """Ordre actuel de la base, règles supprimées comprises."""
        return replay(self.original_order(layer), self.edits(layer))

    def _known(self, member: Member, draft: RuleDraft, changed: frozenset[str]) -> KnownNames:
        """Éléments du contexte que désignent les champs ``changed`` ; un remplacé est écarté."""
        found: dict[str, dict[str, str]] = {}
        profile = func.json_extract(ElementRow.data, "$.profile_type")
        hidden = func.json_extract(ElementRow.data, "$.overridden_by")
        for reference, names in names_cited(draft, changed).items():
            if not names:
                continue
            target = found.setdefault(reference, {})
            for batch in batched(sorted(names), _BATCH, strict=False):
                stmt = select(ElementRow.name, ElementRow.element_id, profile).where(
                    ElementRow.import_id == self.copy.id,
                    ElementRow.context_id == member.context_id,
                    ElementRow.kind.in_(KINDS[reference]),
                    ElementRow.name.in_(batch),
                    hidden.is_(None),
                )
                for name, element_id, profile_type in self.session.execute(stmt):
                    target[f"{profile_type}:{name}" if profile_type else name] = element_id
        return KnownNames(member.context_id, member.context, found)

    # --- Écriture -----------------------------------------------------------------------------

    def write(self, ref: RuleRef, draft: RuleDraft | None, *, check: bool = True) -> None:
        """Met la règle dans l'état ``draft`` partout où elle figure.

        Args:
            ref: règle.
            draft: état voulu ; ``None`` la retire.
            check: refuse un nom qui n'existe dans aucun contexte, sauf s'il était déjà cité.

        Raises:
            ValidationError: nom inconnu.
        """
        places = self.exemplars(ref)
        if draft is None:
            for member in places:
                self._remove(member, created=ref.base_name is None)
            return
        unknown: list[set[tuple[str, str]]] = []
        for member in places:
            resolution = self._resolve(ref, member, draft)
            unknown.append({u for u in resolution.unknown if not self._tolerated(u)})
            self._store(ref, member, resolution)
        missing = set.intersection(*unknown)
        if check and missing:
            self._refuse(ref, missing)

    def _tolerated(self, unknown: tuple[str, str]) -> bool:
        """Zone absente d'un export Panorama : elle est définie par le template du pare-feu."""
        return self.managed and unknown[0] == "zone"

    def _refuse(self, ref: RuleRef, missing: set[tuple[str, str]]) -> None:
        """Refuse les noms inconnus que la règle ne citait pas déjà à l'import."""
        base = self.base_draft(ref)
        known = set().union(*names_cited(base).values()) if base is not None else set()
        new = sorted(f"{label} « {name} »" for label, name in missing if name not in known)
        if new:
            raise ValidationError(f"Introuvable dans la configuration : {', '.join(new)}.")

    def _resolve(self, ref: RuleRef, member: Member, draft: RuleDraft) -> Resolution:
        """Règle résolue dans un contexte."""
        row = self.element(self.base_id, member.element_id) if ref.base_name is not None else None
        if row is None:
            base = self._blank(ref, member, draft)
            changed = frozenset(RuleDraft.model_fields)
        else:
            changed = frozenset(self.describe(row).differences(draft))
            base = SecurityRule.model_validate(row.data)
            if not changed:
                return Resolution(base)
        return resolve(base, draft, self._known(member, draft, changed), changed)

    def _blank(self, ref: RuleRef, member: Member, draft: RuleDraft) -> SecurityRule:
        """Règle créée, avant résolution."""
        return SecurityRule(
            id=member.element_id,
            name=draft.name,
            action=Action.DENY,
            stage=Stage(ref.layer.stage),
            origin=Origin(
                level=OriginLevel(ref.layer.level), name=ref.layer.name, pushed=self.managed
            ),
        )

    def _store(self, ref: RuleRef, member: Member, resolution: Resolution) -> None:
        place = Place(member.device, member.context, member.context_id)
        for element in resolution.added:
            self._add(place, element)
        self._save(ref, member, resolution.rule)

    def _add(self, place: Place, element: NirElement) -> None:
        """Ajoute un élément cité pour la première fois ; il reste, même si plus rien ne le cite."""
        if self.element(self.copy.id, element.id) is not None:
            return
        last = self.session.scalar(
            select(func.max(ElementRow.seq)).where(ElementRow.import_id == self.copy.id)
        )
        row = element_row(self.copy.id, (last or 0) + 1, place, element)
        self.session.execute(insert(ElementRow), [row])
        ranges = (
            list(address_ranges(self.copy.id, element))
            if isinstance(element, AddressObject)
            else []
        )
        if ranges:
            self.session.execute(insert(AddressRangeRow), ranges)

    def _save(self, ref: RuleRef, member: Member, rule: SecurityRule) -> None:
        """Écrit la ligne de la règle et ses références."""
        row = self.element(self.copy.id, member.element_id)
        place = Place(member.device, member.context, member.context_id)
        seq = row.seq if row is not None else self._slot(ref.layer, member.context_id)
        values = element_row(self.copy.id, seq, place, rule)
        if row is None:
            self.session.execute(insert(ElementRow), [values])
        else:
            for name, value in values.items():
                setattr(row, name, value)
            self.session.flush()
        self._unlink(member.element_id)
        references = [
            {"import_id": self.copy.id, "source_id": s, "target_id": t, "kind": k}
            for s, k, t in dict.fromkeys(rule_references(rule))
        ]
        if references:
            self.session.execute(insert(ReferenceRow), references)

    def _slot(self, layer: Layer, context_id: str) -> int:
        """Libère une place à la fin de la base dans un contexte."""
        last = self.session.scalar(
            select(func.max(ElementRow.seq)).where(
                layer.where(self.copy.id), ElementRow.context_id == context_id
            )
        )
        place = (last or 0) + 1
        self.session.execute(
            update(ElementRow)
            .where(ElementRow.import_id == self.copy.id, ElementRow.seq >= place)
            .values(seq=ElementRow.seq + 1)
            .execution_options(synchronize_session=False)
        )
        self.session.expire_all()
        return place

    def _remove(self, member: Member, *, created: bool) -> None:
        """Retire une règle : une règle importée garde sa place, pour l'annulation."""
        self._unlink(member.element_id)
        row = self.element(self.copy.id, member.element_id)
        if row is None:  # pragma: no cover - les exemplaires existent toujours
            return
        if created:
            self.session.delete(row)
        else:
            row.kind = REMOVED
        self.session.flush()

    def _unlink(self, element_id: str) -> None:
        self.session.execute(
            delete(ReferenceRow).where(
                ReferenceRow.import_id == self.copy.id, ReferenceRow.source_id == element_id
            )
        )

    def reorder(self, layer: Layer) -> None:
        """Range les règles de la base dans l'ordre des modifications, dans chaque contexte."""
        rank = {key: index for index, key in enumerate(self.order(layer))}
        keys = {m.element_id: m.key for m in self.members(layer)}
        contexts = {m.context_id for m in self.members(layer)}
        for edit in self.edits(layer):
            if edit.kind == "create":
                keys |= {created_id(c, edit.rule_key): edit.rule_key for c in contexts}
        stmt = select(ElementRow.id, ElementRow.element_id, ElementRow.context_id, ElementRow.seq)
        grouped: dict[str, list[tuple[int, str, int]]] = {}
        for row_id, element_id, context_id, seq in self.session.execute(
            stmt.where(layer.where(self.copy.id)).order_by(ElementRow.seq)
        ):
            grouped.setdefault(str(context_id), []).append((row_id, element_id, seq))
        changes = [
            {"id": row_id, "seq": seq}
            for rows in grouped.values()
            for (row_id, _, old), seq in zip(
                sorted(rows, key=lambda r: rank[keys[r[1]]]), [r[2] for r in rows], strict=True
            )
            if old != seq
        ]
        if changes:
            self.session.execute(update(ElementRow), changes)
            self.session.expire_all()

    def rules_named(self, name: str, contexts: set[str]) -> Iterator[ElementRow]:
        """Règles de ce nom dans ces contextes de la copie."""
        yield from self.session.scalars(
            select(ElementRow).where(
                ElementRow.import_id == self.copy.id,
                ElementRow.kind == RULE,
                ElementRow.name == name,
                ElementRow.context_id.in_(contexts),
            )
        )


def context_ids(document: dict[str, Any]) -> Iterator[tuple[str, list[str]]]:
    """Identifiants des éléments de chaque contexte d'un document enregistré."""

    def walk(value: Any) -> Iterator[str]:
        if isinstance(value, dict):
            if isinstance(value.get("id"), str):
                yield value["id"]
            for item in value.values():
                yield from walk(item)
        elif isinstance(value, list):
            for item in value:
                yield from walk(item)

    for device in document["devices"]:
        for context in device["contexts"]:
            yield context["id"], list(walk(context))
