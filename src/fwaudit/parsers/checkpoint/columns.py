"""Colonnes d'une règle Check Point et intersection avec une règle parente (ADR-0017).

Une couche en ligne ne s'applique qu'au trafic retenu par sa règle parente (« Apply Layer »).
Pour que l'audit lise une politique plate et juste, chaque règle de la couche est restreinte par
l'**intersection exacte** de ses colonnes et de celles de sa parente. Ce qui n'est pas calculable
(éléments opaques, négations) est signalé, jamais arrondi en silence.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Final

from pydantic import JsonValue

from fwaudit.model.addresses import AddressSet
from fwaudit.model.base import make_id
from fwaudit.model.objects import AddressGroup, PortRange, RefList, Schedule, ServiceObject
from fwaudit.model.services import (
    ALL_ICMP,
    ALL_PORTS,
    ICMP_PROTOCOLS,
    PORT_PROTOCOLS,
    ServiceSet,
)
from fwaudit.parsers.checkpoint.builder import ContextBuilder
from fwaudit.parsers.checkpoint.objects import ObjectConverter, is_any
from fwaudit.vendors.checkpoint import EXT_IMPLICIT, EXT_TIMES, Json

MAX_SERVICE_PARTS: Final = 128
ICMP_CODES: Final = 256


@dataclass(frozen=True)
class Side:
    """Colonne source ou destination, ventilée entre les champs du NIR.

    Les trois champs se combinent par « et ».
    """

    zones: RefList = "any"
    addresses: RefList = "any"
    users: RefList = "any"
    negated: bool = False


@dataclass(frozen=True)
class Columns:
    """Critères d'une règle, en références NIR.

    Attributes:
        source: colonne source.
        destination: colonne destination.
        services: services.
        applications: applications.
        schedule: plage horaire.
        notes: critères qui ne sont pas représentables exactement.
        unreachable: aucun trafic ne satisfait à la fois la règle et sa parente.
    """

    source: Side = Side()
    destination: Side = Side()
    services: RefList = "any"
    applications: RefList = "any"
    schedule: str | None = None
    notes: tuple[str, ...] = ()
    unreachable: bool = False

    @property
    def matches_all(self) -> bool:
        """Vrai si la règle retient tout trafic (règle de nettoyage)."""
        return self == Columns()


@dataclass
class ColumnReader:
    """Lecture et intersection des colonnes dans un contexte."""

    ctx: ContextBuilder
    objects: ObjectConverter
    _notes: list[str] = field(default_factory=list)

    # --- Lecture -------------------------------------------------------------------------------

    def read(self, rule: Json) -> Columns:
        """Colonnes d'une règle d'accès."""
        self._notes = []
        source = self._side(rule, "source", users=True)
        destination = self._side(rule, "destination", users=False)
        services, applications = self._services(rule)
        schedule = self._schedule(rule)
        for key in ("vpn", "content"):
            if not self._unrestricted(rule.get(key)):
                self._notes.append(key)
        return Columns(
            source, destination, services, applications, schedule, tuple(sorted(set(self._notes)))
        )

    def references(self, value: object) -> list[object] | None:
        """Références d'une colonne ; ``None`` pour « Any » ou une colonne absente."""
        items = value if isinstance(value, list) else [value]
        items = [item for item in items if item not in (None, "")]
        resolve = self.ctx.state.bag.resolve
        if not items or any(is_any(resolve(i, self.ctx.domain), i) for i in items):
            return None
        return items

    def _unrestricted(self, value: object) -> bool:
        return self.references(value) is None

    def _side(self, rule: Json, key: str, *, users: bool) -> Side:
        negated = rule.get(f"{key}-negate") is True
        items = self.references(rule.get(key))
        if items is None:
            if negated:
                self._notes.append(f"{key}-negate")
            return Side()
        found = [self.objects.ref(item, "address") for item in items]
        kinds = {ref.kind for ref in found}
        ids = tuple(dict.fromkeys(ref.element_id for ref in found))
        if not negated and kinds == {"zone"}:
            return Side(zones=ids)
        if not negated and users and kinds == {"user"}:
            return Side(users=ids)
        ids = tuple(dict.fromkeys(self.objects.address(item) for item in items))
        return Side(addresses=ids, negated=negated)

    def _services(self, rule: Json) -> tuple[RefList, RefList]:
        items = self.references(rule.get("service"))
        if rule.get("service-negate") is True:
            self._notes.append("service-negate")
        if items is None:
            return "any", "any"
        found = [self.objects.ref(item, "service") for item in items]
        if {ref.kind for ref in found} == {"application"}:
            # Une application est aussi limitée à ses services recommandés, absents de l'export.
            self._notes.append("application-services")
            return "any", tuple(dict.fromkeys(ref.element_id for ref in found))
        ids = tuple(dict.fromkeys(self.objects.service(item) for item in items))
        if any(element_id in self.ctx.approximated for element_id in ids):
            self._notes.append("service")
        return ids, "any"

    def _schedule(self, rule: Json) -> str | None:
        items = self.references(rule.get("time"))
        if items is None:
            return None
        found = [self.objects.ref(item, "address") for item in items]
        if any(ref.kind != "schedule" for ref in found):
            self._notes.append("time")
            return None
        return self._combined([ref.element_id for ref in found])

    def _combined(self, ids: list[str]) -> str:
        """Plage unique, ou plage implicite réunissant plusieurs plages."""
        unique = list(dict.fromkeys(ids))
        if len(unique) == 1:
            return unique[0]
        by_id = {schedule.id: schedule for schedule in self.ctx.schedules}
        names = [by_id[element_id].name for element_id in unique]
        element_id = make_id("schedule", self.ctx.context_id, "+".join(unique))
        if element_id not in by_id:
            times: list[JsonValue] = [str(value) for value in unique]
            self.ctx.schedules.append(
                Schedule(
                    id=element_id,
                    name=" + ".join(names)[:1024],
                    recurrence=" + ".join(names),
                    vendor_extensions={EXT_IMPLICIT: True, EXT_TIMES: times},
                )
            )
        return element_id

    # --- Intersection --------------------------------------------------------------------------

    def restrict(self, parent: Columns, child: Columns) -> Columns:
        """Critères de ``child`` restreints à ceux de sa règle parente."""
        self._notes = [*parent.notes, *child.notes]
        empty = False
        sides = []
        for outer, inner in (
            (parent.source, child.source),
            (parent.destination, child.destination),
        ):
            side, is_empty = self._restrict_side(outer, inner)
            sides.append(side)
            empty = empty or is_empty
        services, no_service = self._restrict_services(parent.services, child.services)
        applications = self._common_opaque(parent.applications, child.applications)
        schedules = [s for s in (parent.schedule, child.schedule) if s is not None]
        if len(set(schedules)) > 1:
            self._notes.append("time")
        return replace(
            child,
            source=sides[0],
            destination=sides[1],
            services=services,
            applications=applications,
            schedule=self._combined(schedules) if schedules else None,
            notes=tuple(sorted(set(self._notes))),
            unreachable=parent.unreachable or child.unreachable or empty or no_service,
        )

    def _restrict_side(self, outer: Side, inner: Side) -> tuple[Side, bool]:
        zones, no_zone = _common(outer.zones, inner.zones)
        users = self._common_opaque(outer.users, inner.users)
        if inner.addresses == "any":
            merged, negated, empty = outer.addresses, outer.negated, False
        elif outer.addresses == "any" or (outer.addresses, outer.negated) == (
            inner.addresses,
            inner.negated,
        ):
            merged, negated, empty = inner.addresses, inner.negated, False
        elif outer.negated or inner.negated:
            self._notes.append("negate")
            merged, negated, empty = inner.addresses, inner.negated, False
        else:
            merged, empty = self._restrict_addresses(outer.addresses, inner.addresses)
            negated = False
        return Side(zones, merged, users, negated), empty or no_zone

    def _common_opaque(self, outer: RefList, inner: RefList) -> RefList:
        """Références communes ; deux rôles ou applications distincts peuvent se recouvrir."""
        shared, empty = _common(outer, inner)
        if empty:
            self._notes.append("intersection")
        return shared

    def _restrict_addresses(self, outer: RefList, inner: RefList) -> tuple[RefList, bool]:
        outer_set = self._addresses(outer)
        inner_set = self._addresses(inner)
        if inner_set.issubset(outer_set):
            return inner, False
        if outer_set.issubset(inner_set):
            return outer, False
        common = outer_set.intersection(inner_set)
        if outer_set.opaque or inner_set.opaque:
            # Un domaine ou un objet dynamique peut recouvrir une adresse : inconnu hors ligne.
            self._notes.append("intersection")
            return inner, False
        if not common:
            return inner, True
        name = "intersection avec la règle parente"
        try:
            members = self.objects.interval_parts(common, name)
        except ValueError:
            self._notes.append("intersection")
            return inner, False
        group = AddressGroup(
            id=self.ctx.make("address_group", "intersection", *members),
            name=name,
            member_ids=members,
            vendor_extensions={EXT_IMPLICIT: True},
        )
        return (self.ctx.add_address_group(group),), False

    def _addresses(self, refs: RefList) -> AddressSet:
        return self.ctx.address_union(tuple(refs))

    def _restrict_services(self, outer: RefList, inner: RefList) -> tuple[RefList, bool]:
        if inner == "any" or outer == "any" or set(outer) == set(inner):
            return (outer if inner == "any" else inner), False
        parts: tuple[str, ...] | None = None
        outer_set = self.ctx.service_union(tuple(outer))
        inner_set = self.ctx.service_union(tuple(inner))
        if not any(ref in self.ctx.approximated for ref in (*outer, *inner)):
            if inner_set.issubset(outer_set) or outer_set.issubset(inner_set):
                return (inner if inner_set.issubset(outer_set) else outer), False
            common = outer_set.intersection(inner_set)
            if not common:
                return inner, True
            parts = self._service_parts(common)
        if parts is None:
            self._notes.append("intersection")
            return inner, False
        return parts, False

    def _service_parts(self, value: ServiceSet) -> tuple[str, ...] | None:
        """Services implicites couvrant exactement ``value``, si c'est possible."""
        boxes = value.boxes.boxes
        if len(boxes) > MAX_SERVICE_PARTS:
            return None
        ids: list[str] = []
        for (first, last), source, destination, icmp in boxes:
            fields = _box_fields(first, source, destination, icmp) if first == last else None
            if fields is None:
                return None
            service = ServiceObject(
                id=self.ctx.make(
                    "service", "intersection", repr((first, source, destination, icmp))
                ),
                name="intersection avec la règle parente",
                vendor_extensions={EXT_IMPLICIT: True},
                **fields,  # type: ignore[arg-type]
            )
            ids.append(self.ctx.add_service(service))
        return tuple(ids)


def _box_fields(
    protocol: int, source: tuple[int, int], destination: tuple[int, int], icmp: tuple[int, int]
) -> dict[str, object] | None:
    """Champs NIR d'un pavé de l'espace des services, s'il est représentable par un objet."""
    fields: dict[str, object] = {"protocol": protocol}
    if protocol in PORT_PROTOCOLS:
        fields["destination_ports"] = (PortRange(start=destination[0], end=destination[1]),)
        if source != ALL_PORTS:
            fields["source_ports"] = (PortRange(start=source[0], end=source[1]),)
    elif protocol in ICMP_PROTOCOLS and icmp != ALL_ICMP:
        kind, code = divmod(icmp[0], ICMP_CODES)
        if icmp[0] == icmp[1]:
            fields.update(icmp_type=kind, icmp_code=code)
        elif icmp == (kind * ICMP_CODES, kind * ICMP_CODES + ICMP_CODES - 1):
            fields["icmp_type"] = kind
        else:
            return None
    return fields


def _common(outer: RefList, inner: RefList) -> tuple[RefList, bool]:
    """Références communes à deux listes, et vrai si elles n'en ont aucune."""
    if outer == "any":
        return inner, False
    if inner == "any":
        return outer, False
    shared = tuple(ref for ref in inner if ref in outer)
    return (shared, False) if shared else (inner, True)


def constant_name(ctx: ContextBuilder, value: object) -> str:
    """Nom d'une constante (action, suivi) donnée par identifiant, nom ou objet."""
    item = ctx.state.bag.resolve(value, ctx.domain)
    if item is not None:
        return str(item["name"])
    if isinstance(value, dict):
        value = value.get("name")
    return value if isinstance(value, str) else ""
