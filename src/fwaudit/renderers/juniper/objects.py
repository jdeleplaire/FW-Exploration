"""Rendu Junos des adresses, applications et plages horaires (ADR-0019)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from fwaudit.model.base import NirElement
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    PortRange,
    RefList,
    Schedule,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.report import Severity
from fwaudit.model.services import ANY_SERVICE, ICMP_PROTOCOLS, MAX_PORT, PROTO_ICMPV6
from fwaudit.renderers.juniper.state import (
    ANY,
    Facts,
    Output,
    Section,
    Spot,
    Words,
    clean_name,
    distinct,
    text_words,
)
from fwaudit.vendors.juniper import (
    EXT_BOOK,
    EXT_IMPLICIT,
    EXT_PREDEFINED,
    EXT_SOURCE,
    EXT_UNRESOLVED,
    GLOBAL_BOOK,
    PROTOCOL_NAMES,
    source_lines,
    split_command,
)

_BOOK: Final = ("security", "address-book")
_ZONE_BOOK: Final = "zone:"
_ATTACH_WORDS: Final = 6
_TERM_WORDS: Final = frozenset(
    {
        "protocol",
        "source-port",
        "destination-port",
        "icmp-type",
        "icmp-code",
        "icmp6-type",
        "icmp6-code",
        "term",
    }
)


class ObjectWriter:
    """Écriture des objets d'un contexte et désignation de ces objets dans les règles."""

    def __init__(self, output: Output) -> None:
        """Prépare l'écriture."""
        self.output = output
        self._copies: dict[str, str] = {}
        self._applications: dict[str, str] = {}
        self._writable: dict[str, bool] = {}
        self._zone_books = _attachments(output)

    def write(self) -> None:
        """Écrit les objets définis dans le contexte."""
        context = self.output.context
        for address in context.addresses:
            self._emit_address(address)
        for group in context.address_groups:
            self._emit_address(group)
        for service in context.services:
            self._emit_service(service)
        for service_group in context.service_groups:
            self._emit_service(service_group)
        for schedule in context.schedules:
            self._emit_schedule(schedule)

    def _settled(self, element: NirElement) -> bool:
        """Vrai si l'élément n'a rien à régénérer (inchangé, ou créé par l'analyse)."""
        if self.output.unchanged(element):
            self.output.original(element, Section.OBJECT)
            return True
        return self.output.silent(element)

    # --- Adresses ------------------------------------------------------------------------------

    def _emit_address(self, element: AddressObject | AddressGroup) -> None:
        if self._settled(element):
            return
        if not self.writable(element.id):
            self._unwritten(element)
            return
        if self.is_any(element.id) and EXT_SOURCE not in element.vendor_extensions:
            return  # désigné par « any » dans les règles
        book = str(element.vendor_extensions.get(EXT_BOOK, GLOBAL_BOOK))
        self._write_address(element, book, self.output.name(element.id))

    def _write_address(self, element: AddressObject | AddressGroup, book: str, name: str) -> None:
        """Définit une adresse ou un ensemble dans un carnet."""
        head = (
            ("security", "zones", "security-zone", book.removeprefix(_ZONE_BOOK), "address-book")
            if book.startswith(_ZONE_BOOK)
            else (*_BOOK, book)
        )
        facts: dict[Words, Words] = {}
        if element.comment:
            facts["description", element.comment] = ("description", text_words(element.comment))
        if isinstance(element, AddressObject):
            kind = "address"
            value = address_words(element)
            facts[value] = value
        else:
            kind = "address-set"
            for member in element.member_ids:
                target = self.output.elements[member]
                word = "address" if isinstance(target, AddressObject) else "address-set"
                if self.opaque(target):
                    word = self._opaque_kind(element, target.name)
                fact = (word, self._in_book(member, book))
                facts[fact] = fact
        spot = Spot((*head, kind, name), Section.OBJECT, len(head) + 2)
        self.output.merge(element, spot, facts, lambda tail: tail or None)

    def opaque(self, element: NirElement) -> bool:
        """Groupe dont le contenu n'est pas connu."""
        return isinstance(element, AddressGroup) and element.dynamic_filter is not None

    def _opaque_kind(self, parent: AddressGroup, name: str) -> str:
        """Mot qui citait un nom non résolu dans un ensemble d'origine."""
        for _, text in source_lines(parent):
            words = split_command(text)
            if words[-1] == name:
                return words[-2]
        return "address"

    def _in_book(self, element_id: str, book: str) -> str:
        """Nom d'une adresse dans un carnet donné, copiée dans le carnet global au besoin."""
        element = self.output.elements[element_id]
        own = element.vendor_extensions.get(EXT_BOOK, GLOBAL_BOOK)
        if self._implicit(element):
            return self._copy(element_id)
        if own == book or self.output.silent(element):
            return self.output.name(element_id)
        return self._copy(element_id)

    def _implicit(self, element: NirElement) -> bool:
        return bool(element.vendor_extensions.get(EXT_IMPLICIT))

    def _copy(self, element_id: str) -> str:
        """Copie d'une adresse dans le carnet global, sous un nom libre."""
        if element_id not in self._copies:
            element = self.output.elements[element_id]
            taken = {*self.output.names.values(), *self._copies.values()}
            taken |= {e.name for e in self.output.elements.values()}
            name = distinct(clean_name(f"fwaudit-{self.output.name(element_id)}"), taken)
            self._copies[element_id] = name
            if isinstance(element, AddressObject | AddressGroup):
                fresh = element.model_copy(update={"vendor_extensions": {}})
                self._write_address(fresh, GLOBAL_BOOK, name)
        return self._copies[element_id]

    def address_names(self, refs: RefList, zone: str | None) -> list[str] | None:
        """Noms des adresses d'une règle vue depuis une zone ; ``None`` si l'une est impossible.

        Args:
            refs: adresses.
            zone: zone de ce côté de la règle, ``None`` pour une politique globale.
        """
        if refs == ANY or any(self.is_any(ref) for ref in refs):
            return [ANY]
        if not all(map(self.writable, refs)):
            return None
        return [self._seen_from(ref, zone) for ref in refs]

    def _seen_from(self, element_id: str, zone: str | None) -> str:
        """Nom qui désigne bien cette adresse depuis ``zone``, carnets de zone compris."""
        element = self.output.elements[element_id]
        if self._implicit(element):
            return self._copy(element_id)
        if self.output.silent(element):
            return self.output.name(element_id)
        name = self.output.name(element_id)
        books = [*self._zone_books.get(zone or "", []), GLOBAL_BOOK]
        own = element.vendor_extensions.get(EXT_BOOK, GLOBAL_BOOK)
        for book in books:
            if book == own:
                return name
            if self._defines(book, name):
                break
        return self._copy(element_id)

    def _defines(self, book: str, name: str) -> bool:
        context = self.output.context
        return any(
            self.output.name(e.id) == name
            and e.vendor_extensions.get(EXT_BOOK, GLOBAL_BOOK) == book
            and not self.output.silent(e)
            for e in (*context.addresses, *context.address_groups)
        )

    # --- Applications --------------------------------------------------------------------------

    def _emit_service(self, element: ServiceObject | ServiceGroup) -> None:
        if self._settled(element):
            return
        if not self.writable(element.id):
            self._unwritten(element)
            return
        if self.is_any(element.id) and EXT_SOURCE not in element.vendor_extensions:
            return
        self._write_service(element, self.output.name(element.id))

    def _write_service(self, element: ServiceObject | ServiceGroup, name: str) -> None:
        comment = text_words(element.comment)
        facts: dict[Words, Words] = (
            {("description", element.comment or ""): ("description", comment)} if comment else {}
        )
        origin = self.output.path_of(element)
        single = isinstance(element, ServiceObject)
        if single or origin[1:2] == ("application",):
            terms = [term for leaf in self._leaves(element.id) for term in service_terms(leaf)]
            facts.update(_term_facts(terms))
            spot = Spot(("applications", "application", name), Section.OBJECT, 3)
            self.output.merge(element, spot, facts, _application_fact)
            return
        for member in element.member_ids if isinstance(element, ServiceGroup) else ():
            word = "application-set" if self._is_set(member) else "application"
            fact = (word, self._application(member))
            facts[fact] = fact
        spot = Spot(("applications", "application-set", name), Section.OBJECT, 3)
        self.output.merge(element, spot, facts, lambda tail: tail or None)

    def _is_set(self, element_id: str) -> bool:
        """Vrai si l'élément est écrit comme un ensemble d'applications."""
        element = self.output.elements[element_id]
        if not isinstance(element, ServiceGroup):
            return False
        if EXT_SOURCE in element.vendor_extensions:
            return self.output.path_of(element)[1:2] != ("application",)
        return not self.output.silent(element)

    def _application(self, element_id: str) -> str:
        """Nom de l'application qui décrit un service, créée s'il était écrit en clair."""
        element = self.output.elements[element_id]
        if not self._implicit(element):
            return self.output.name(element_id)
        if element_id not in self._applications:
            taken = {*self.output.names.values(), *self._applications.values()}
            name = distinct(clean_name(element.name, strict=True), taken)
            self._applications[element_id] = name
            if isinstance(element, ServiceObject):
                fresh = element.model_copy(update={"vendor_extensions": {}})
                self._write_service(fresh, name)
        return self._applications[element_id]

    def application_names(self, refs: RefList) -> list[str] | None:
        """Applications d'une règle ; ``None`` si l'une d'elles est impossible à écrire."""
        if refs == ANY or any(self.is_any(ref) for ref in refs):
            return [ANY]
        if not all(map(self.writable, refs)):
            return None
        return [self._application(ref) for ref in refs]

    def _leaves(self, element_id: str) -> list[ServiceObject]:
        element = self.output.elements[element_id]
        if isinstance(element, ServiceObject):
            return [element]
        members = element.member_ids if isinstance(element, ServiceGroup) else ()
        return [leaf for member in members for leaf in self._leaves(member)]

    # --- Plages horaires -----------------------------------------------------------------------

    def _emit_schedule(self, schedule: Schedule) -> None:
        if self._settled(schedule):
            return
        if not self.schedulable(schedule.id):
            return  # signalé sur chaque règle qui s'en sert
        periods: list[Words] = []
        if schedule.start and schedule.end:
            first, last = (f"{d:%Y-%m-%d.%H:%M}" for d in (schedule.start, schedule.end))
            periods.append(("start-date", first, "stop-date", last))
        elif schedule.recurrence:
            periods.extend(tuple(item.split()) for item in schedule.recurrence.split("; "))
        facts = {period: period for period in periods}
        if schedule.comment:
            facts["description", schedule.comment] = ("description", text_words(schedule.comment))
        path = ("schedulers", "scheduler", self.output.name(schedule.id))
        spot = Spot(path, Section.OBJECT, len(path))
        self.output.merge(schedule, spot, facts, lambda tail: tail or None)

    def schedulable(self, schedule_id: str) -> bool:
        """Vrai si la plage horaire a un équivalent Junos."""
        schedule = self.output.elements.get(schedule_id)
        if not isinstance(schedule, Schedule):
            return False
        dated = bool(schedule.start and schedule.end) and schedule.recurrence is None
        return dated or EXT_SOURCE in schedule.vendor_extensions

    # --- Ce qui peut s'écrire ------------------------------------------------------------------

    def is_any(self, element_id: str) -> bool:
        """Vrai si l'élément couvre toutes les adresses, ou tous les services."""
        element = self.output.elements[element_id]
        if isinstance(element, AddressObject | AddressGroup):
            return self.output.index.resolve_addresses((element_id,)).is_any
        return ANY_SERVICE.issubset(self.output.index.resolve_services((element_id,)))

    def writable(self, element_id: str) -> bool:
        """Vrai si l'élément a un équivalent Junos (un nom déjà connu de l'équipement en est un)."""
        if element_id not in self._writable:
            element = self.output.elements[element_id]
            ext = element.vendor_extensions
            known = self.output.native and bool(
                ext.get(EXT_PREDEFINED) or ext.get(EXT_UNRESOLVED) or self.output.unchanged(element)
            )
            self._writable[element_id] = known or self._translatable(element)
        return self._writable[element_id]

    def _translatable(self, element: NirElement) -> bool:
        if isinstance(element, AddressObject):
            return element.kind is not AddressKind.FQDN or "*" not in (element.value or "")
        if isinstance(element, AddressGroup | ServiceGroup):
            return bool(element.member_ids) and all(map(self.writable, element.member_ids))
        return True

    def _unwritten(self, element: NirElement) -> None:
        self.output.state.issue(
            Severity.LOSS,
            "object.unconverted",
            f"« {element.name} » : contenu vide, dynamique ou sans équivalent Junos, non écrit.",
            element.id,
        )


# --- Écriture des valeurs ----------------------------------------------------------------------


def _attachments(output: Output) -> dict[str, list[str]]:
    """Carnets d'adresses de chaque zone, par nom de zone."""
    found: dict[str, list[str]] = {}
    for _, text in source_lines(output.context):
        words = split_command(text)[1 + len(output.prefix) :]
        if words[:2] == _BOOK and len(words) == _ATTACH_WORDS and words[3:5] == ("attach", "zone"):
            found.setdefault(words[5], []).append(words[2])
    context = output.context
    for element in (*context.addresses, *context.address_groups):
        book = element.vendor_extensions.get(EXT_BOOK)
        if isinstance(book, str) and book.startswith(_ZONE_BOOK):
            books = found.setdefault(book.removeprefix(_ZONE_BOOK), [])
            if book not in books:
                books.append(book)
    return found


def address_words(address: AddressObject) -> Words:
    """Valeur d'une entrée de carnet."""
    value, end = address.value or "", address.value_end or ""
    if address.kind is AddressKind.FQDN:
        return ("dns-name", value)
    if address.kind is AddressKind.RANGE:
        return ("range-address", value, "to", end)
    if address.kind is AddressKind.WILDCARD:
        # Le NIR note par 1 les bits libres ; Junos, par 1 les bits à comparer.
        mask = ".".join(str(255 - int(part)) for part in end.split("."))
        return ("wildcard-address", f"{value}/{mask}")
    if address.kind is AddressKind.HOST:
        return (f"{value}/{128 if ':' in value else 32}",)
    return (value,)


def port_text(ports: PortRange) -> str:
    """Port seul ou plage ``début-fin``."""
    return str(ports.start) if ports.start == ports.end else f"{ports.start}-{ports.end}"


def _choices(ranges: Iterable[PortRange]) -> list[str | None]:
    """Plages à écrire ; ``None`` quand tous les ports sont couverts."""
    found = list(ranges)
    if not found or any(r.start == 0 and r.end == MAX_PORT for r in found):
        return [None]
    return [port_text(r) for r in found]


def service_terms(service: ServiceObject) -> list[list[Words]]:
    """Termes d'application couvrant exactement un service."""
    protocol: Words = ("protocol", PROTOCOL_NAMES.get(service.protocol, str(service.protocol)))
    if service.protocol in ICMP_PROTOCOLS:
        word = "icmp6" if service.protocol == PROTO_ICMPV6 else "icmp"
        values = (("type", service.icmp_type), ("code", service.icmp_code))
        return [[protocol, *((f"{word}-{key}", str(v)) for key, v in values if v is not None)]]
    terms = []
    for source in _choices(service.source_ports):
        for destination in _choices(service.destination_ports):
            term = [protocol]
            term.extend([("source-port", source)] if source else [])
            term.extend([("destination-port", destination)] if destination else [])
            terms.append(term)
    return terms


def _term_facts(terms: list[list[Words]]) -> Facts:
    """Fins de commande d'une application, un terme numéroté par combinaison."""
    if len(terms) == 1:
        return {words: words for words in terms[0]}
    return {
        ("term", f"t{number}", *words): ("term", f"t{number}", *words)
        for number, term in enumerate(terms, 1)
        for words in term
    }


def _application_fact(tail: Words) -> Words | None:
    """Fait d'une ligne d'application ; les options (délai, ALG) ne sont pas modélisées."""
    return tail if tail and tail[0] in {*_TERM_WORDS, "description"} else None
