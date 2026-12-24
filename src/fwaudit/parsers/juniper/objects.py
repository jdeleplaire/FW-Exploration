"""Carnets d'adresses, applications et plages horaires Junos (ADR-0019).

Un nom d'adresse se cherche dans le carnet de la zone, puis dans le carnet global. Un nom
d'application se cherche dans la configuration, dans le groupe ``junos-defaults`` s'il a été
exporté, puis dans la table des applications prédéfinies connues. Un nom introuvable donne un
élément sans contenu, jamais « any ».
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    PortRange,
    Schedule,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.juniper.builder import ContextBuilder, Ports, prefix_value
from fwaudit.parsers.juniper.tree import Node, own_statements, take
from fwaudit.vendors.juniper import (
    EXT_BOOK,
    EXT_PREDEFINED,
    EXT_UNRESOLVED,
    GLOBAL_BOOK,
    ICMP6_TYPES,
    ICMP_TYPES,
    PREDEFINED,
    PREDEFINED_SETS,
    PROTOCOLS,
    RPC_PREFIXES,
    port_number,
)

#: Profondeur d'imbrication au-delà de laquelle un ensemble est tenu pour illisible.
MAX_NESTING: Final = 64
_SPEC: Final = (
    "protocol",
    "source-port",
    "destination-port",
    "icmp-type",
    "icmp-code",
    "icmp6-type",
    "icmp6-code",
    "application-protocol",
    "inactivity-timeout",
    "rpc-program-number",
    "uuid",
    "ether-type",
    "description",
    "alg",
)
_DATE: Final = re.compile(r"^\d{4}-\d{2}-\d{2}\.\d{2}:\d{2}$")
_ANY_FAMILIES: Final = {"any-ipv4": "0.0.0.0/0", "any-ipv6": "::/0"}


@dataclass(frozen=True)
class Spec:
    """Protocole et ports d'un terme d'application."""

    protocol: int
    destinations: Ports = ()
    sources: Ports = ()
    icmp: tuple[int | None, int | None] = (None, None)
    note: str | None = None


@dataclass
class _Book:
    """Carnet d'adresses et identifiants de ses entrées."""

    key: str
    node: Node
    ids: dict[str, str] = field(default_factory=dict)


class ObjectReader:
    """Lecture des objets d'un contexte et résolution de leurs noms.

    Attributes:
        notes: raison pour laquelle un service n'est connu qu'approximativement, par identifiant.
    """

    def __init__(self, ctx: ContextBuilder, defaults: Node) -> None:
        """Prépare la lecture.

        Args:
            ctx: contexte en construction.
            defaults: groupe ``junos-defaults``, vide s'il n'est pas dans le fichier.
        """
        self.ctx = ctx
        self.defaults = defaults
        self.notes: dict[str, str] = {}
        self._books: dict[str, _Book] = {}
        self._zone_books: dict[str, list[str]] = {}
        self._applications: dict[str, str] = {}

    # --- Carnets d'adresses --------------------------------------------------------------------

    def read_addresses(self) -> None:
        """Lit tous les carnets, attachés à une zone ou définis dans la zone."""
        for node in self.ctx.root.get("security", "address-book").active():
            self._books[node.word] = _Book(node.word, node)
            for name in node.values("attach", "zone"):
                self._zone_books.setdefault(name, []).append(node.word)
        for zone in self.ctx.root.get("security", "zones", "security-zone").active():
            if zone.has("address-book"):
                key = f"zone:{zone.word}"
                self._books[key] = _Book(key, zone.get("address-book"))
                self._zone_books.setdefault(zone.word, []).append(key)
        for book in self._books.values():
            for node in book.node.get("address").active():
                self._address(book, node)
            for node in book.node.get("address-set").active():
                self._address_set(book, node.word, ())

    def _extensions(self, book: _Book, node: Node) -> dict[str, JsonValue]:
        found = take(own_statements([node]))
        if book.key != GLOBAL_BOOK:
            found[EXT_BOOK] = book.key
        return found

    def _address(self, book: _Book, node: Node) -> None:
        paths = node.paths()
        comment = next((p[1] for p in paths if p[0] == "description" and len(p) > 1), None)
        values = [p for p in paths if p and p[0] != "description"]
        extensions = self._extensions(book, node)
        source = self.ctx.state.source(own_statements([node]))
        element_id = self.ctx.make("address", book.key, node.word)
        try:
            kind, value, end = _address_value(values)
            self.ctx.addresses[element_id] = AddressObject(
                id=element_id,
                name=node.word,
                kind=kind,
                value=value,
                value_end=end,
                comment=comment,
                source_ref=source,
                vendor_extensions=extensions,
            )
        except ValueError:
            element_id = self.ctx.make("address_group", book.key, node.word)
            self.ctx.address_groups[element_id] = AddressGroup(
                id=element_id,
                name=node.word,
                dynamic_filter=f"valeur non comprise : {' '.join(values[0]) if values else ''}",
                comment=comment,
                source_ref=source,
                vendor_extensions={**extensions, EXT_UNRESOLVED: True},
            )
            self.ctx.state.issue(
                Severity.WARNING,
                "object.unreadable",
                f"Adresse « {node.word} » : valeur non comprise, conservée telle quelle.",
                element_id,
            )
        book.ids[node.word] = element_id

    def _address_set(self, book: _Book, name: str, parents: tuple[str, ...]) -> str:
        """Ensemble d'adresses, ses membres d'abord."""
        node = book.node.get("address-set", name)
        element_id = self.ctx.make("address_group", book.key, name)
        if element_id in self.ctx.address_groups:
            return element_id
        inner = (*parents, name)
        members = [self._member(book, "address", word, inner) for word in node.values("address")]
        members.extend(
            self._member(book, "address-set", word, inner) for word in node.values("address-set")
        )
        self.ctx.address_groups[element_id] = AddressGroup(
            id=element_id,
            name=name,
            member_ids=tuple(dict.fromkeys(members)),
            comment=node.value("description"),
            source_ref=self.ctx.state.source(own_statements([node])),
            vendor_extensions=self._extensions(book, node),
        )
        book.ids.setdefault(name, element_id)
        return element_id

    def _member(self, book: _Book, kind: str, name: str, parents: tuple[str, ...]) -> str:
        if kind == "address" and name in book.ids:
            return book.ids[name]
        if kind == "address-set" and book.node.has("address-set", name):
            if name in parents or len(parents) >= MAX_NESTING:
                return self.ctx.unresolved_address(name, "ensemble qui se contient lui-même")
            return self._address_set(book, name, parents)
        return self.ctx.unresolved_address(name, f"non définie dans le carnet « {book.key} »")

    def address(self, name: str, zones: Iterable[str] = ()) -> str:
        """Identifiant de l'adresse ``name`` vue depuis ``zones``."""
        if name in _ANY_FAMILIES:
            return self._any_family(name)
        keys = [key for zone in zones for key in self._zone_books.get(zone, [])]
        for key in [*keys, GLOBAL_BOOK]:
            book = self._books.get(key)
            if book is not None and name in book.ids:
                return book.ids[name]
        return self.ctx.unresolved_address(name, "non définie dans les carnets de la zone")

    def _any_family(self, name: str) -> str:
        """``any-ipv4`` et ``any-ipv6`` : tout l'espace d'une famille."""
        element_id = self.ctx.make("address", "predefined", name)
        self.ctx.addresses.setdefault(
            element_id,
            AddressObject(
                id=element_id,
                name=name,
                kind=AddressKind.NETWORK,
                value=_ANY_FAMILIES[name],
                vendor_extensions={EXT_PREDEFINED: True},
            ),
        )
        return element_id

    # --- Applications --------------------------------------------------------------------------

    def read_applications(self) -> None:
        """Lit les applications et ensembles d'applications de la configuration."""
        for node in self.ctx.root.get("applications", "application").active():
            self.application(node.word)
        for node in self.ctx.root.get("applications", "application-set").active():
            self.application(node.word)

    def application(self, name: str, parents: tuple[str, ...] = ()) -> str:
        """Identifiant du service ou groupe de services qui décrit l'application ``name``."""
        if name in self._applications:
            return self._applications[name]
        if name in parents or len(parents) >= MAX_NESTING:
            return self._recursive(name)
        found = self._definition(name, parents)
        self._applications[name] = found
        return found

    def _recursive(self, name: str) -> str:
        """Ensemble cité par lui-même : un groupe vide, distinct de l'ensemble en cours."""
        reason = "ensemble qui se contient lui-même"
        element_id = self.ctx.make("service_group", "recursive", name)
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True}
        )
        self.notes[element_id] = f"application « {name} » : {reason}"
        self.ctx.state.issue(
            Severity.WARNING,
            "application.unresolved",
            f"Application « {name} » : {reason}.",
            element_id,
        )
        return element_id

    def _definition(self, name: str, parents: tuple[str, ...]) -> str:
        own = self.ctx.root.get("applications")
        defaults = self.defaults.get("applications")
        for source in (own, defaults):
            if source.has("application", name):
                node = source.get("application", name)
                extensions = self._application_extensions(node, own=source is own)
                return self._application(name, node, extensions)
            if source.has("application-set", name):
                node = source.get("application-set", name)
                members = [*node.values("application"), *node.values("application-set")]
                return self._set(
                    name,
                    members,
                    parents,
                    self._application_extensions(node, own=source is own),
                    node.value("description"),
                )
        if name in PREDEFINED_SETS:
            return self._set(name, PREDEFINED_SETS[name], parents, {EXT_PREDEFINED: True})
        return self._predefined(name)

    @staticmethod
    def _application_extensions(node: Node, *, own: bool) -> dict[str, JsonValue]:
        return take(own_statements([node])) if own else {EXT_PREDEFINED: True}

    def _set(
        self,
        name: str,
        members: Iterable[str],
        parents: tuple[str, ...],
        extensions: dict[str, JsonValue],
        comment: str | None = None,
    ) -> str:
        ids = [self.application(member, (*parents, name)) for member in members]
        element_id = self.ctx.make("service_group", name)
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id,
            name=name,
            member_ids=tuple(dict.fromkeys(ids)),
            comment=comment,
            source_ref=self.ctx.state.source(),
            vendor_extensions=extensions,
        )
        notes = [self.notes[member] for member in ids if member in self.notes]
        if notes:
            self.notes[element_id] = " ; ".join(dict.fromkeys(notes))
        return element_id

    def _application(self, name: str, node: Node, extensions: dict[str, JsonValue]) -> str:
        """Application définie : un objet, ou un groupe d'un objet par terme."""
        source = self.ctx.state.source(own_statements([node]))
        comment = node.value("description")
        try:
            terms = [read_spec(term) for term in node.get("term").active()] or [read_spec(node)]
        except ValueError as error:
            return self._unknown(name, str(error), {**extensions, EXT_UNRESOLVED: True}, comment)
        note = next((t.note for t in terms if t.note), None)
        if len(terms) == 1:
            element_id = self.ctx.make("service", name)
            self.ctx.services[element_id] = _service(terms[0], element_id, name).model_copy(
                update={"comment": comment, "source_ref": source, "vendor_extensions": extensions}
            )
        else:
            element_id = self.ctx.make("service_group", name)
            members = [
                self.ctx.service(t.protocol, t.destinations, t.sources, t.icmp) for t in terms
            ]
            self.ctx.service_groups[element_id] = ServiceGroup(
                id=element_id,
                name=name,
                member_ids=tuple(dict.fromkeys(members)),
                comment=comment,
                source_ref=source,
                vendor_extensions=extensions,
            )
        if note:
            self.notes[element_id] = f"application « {name} » : {note}"
        return element_id

    def _predefined(self, name: str) -> str:
        terms = PREDEFINED.get(name)
        if terms is not None and len(terms) == 1:
            return self._term(terms[0], name)
        if terms is not None:
            return self._predefined_group(name, [self._term(term) for term in terms])
        port = next((p for prefix, p in RPC_PREFIXES.items() if name.startswith(prefix)), None)
        if port is None:
            why = "application prédéfinie dont la définition n'est pas connue de fwaudit"
            return self._unknown(name, why if name.startswith("junos-") else "non définie")
        protocols = {"tcp": (6,), "udp": (17,)}.get(name.rpartition("-")[2], (6, 17))
        found = self._predefined_group(
            name, [self.ctx.service(p, ((port, port),)) for p in protocols]
        )
        self.notes[found] = f"application « {name} » : ports dynamiques ouverts par RPC"
        return found

    def _term(self, term: tuple[int, int | None, int | None, int | None], name: str = "") -> str:
        protocol, first, last, icmp = term
        ports = ((first, last or first),) if first is not None else ()
        return self.ctx.service(protocol, ports, (), (icmp, None), name or None)

    def _predefined_group(self, name: str, members: list[str]) -> str:
        element_id = self.ctx.make("service_group", name)
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id,
            name=name,
            member_ids=tuple(members),
            source_ref=self.ctx.state.source(),
            vendor_extensions={EXT_PREDEFINED: True},
        )
        return element_id

    def _unknown(
        self,
        name: str,
        reason: str,
        extensions: dict[str, JsonValue] | None = None,
        comment: str | None = None,
    ) -> str:
        """Application au contenu inconnu : un groupe vide, signalé."""
        element_id = self.ctx.make("service_group", name)
        if element_id not in self.ctx.service_groups:
            self.ctx.service_groups[element_id] = ServiceGroup(
                id=element_id,
                name=name,
                comment=comment,
                source_ref=self.ctx.state.source(),
                vendor_extensions=extensions or {EXT_UNRESOLVED: True},
            )
        self.notes[element_id] = f"application « {name} » : {reason}"
        hint = (
            " Joindre au fichier la sortie de « show configuration groups junos-defaults »."
            if name.startswith("junos-")
            else ""
        )
        self.ctx.state.issue(
            Severity.WARNING,
            "application.unresolved",
            f"Application « {name} » : {reason}.{hint}",
            element_id,
        )
        return element_id


# --- Valeurs -----------------------------------------------------------------------------------


def _address_value(values: list[list[str]]) -> tuple[AddressKind, str, str | None]:
    """Nature et valeur d'une entrée de carnet.

    Raises:
        ValueError: valeur absente ou non comprise.
    """
    match values[0] if values else []:
        case ["dns-name", name, *_]:
            return AddressKind.FQDN, name, None
        case ["range-address", first, "to", last]:
            return prefix_value(first, last)
        case ["wildcard-address", text]:
            address, _, mask = text.partition("/")
            # Junos note par 1 les bits à comparer ; le NIR, par 1 les bits libres.
            free = int(ipaddress.IPv4Address(mask)) ^ 0xFFFFFFFF
            return AddressKind.WILDCARD, address, str(ipaddress.IPv4Address(free))
        case [prefix]:
            return prefix_value(prefix)
    msg = "forme inconnue"
    raise ValueError(msg)


def _ports(words: list[str]) -> Ports:
    """Plages de ports : ``80``, ``8000-8010``, ``80 to 90`` ou un nom.

    Raises:
        ValueError: port illisible.
    """
    text = "-".join(word for word in words if word != "to")
    if not text:
        return ()
    try:
        return ((port_number(text), port_number(text)),)
    except ValueError:
        first, _, last = text.partition("-")
        return ((port_number(first), port_number(last)),)


def _icmp(options: dict[str, list[str]], suffix: str, names: dict[str, int]) -> int | None:
    words = options.get(f"icmp-{suffix}") or options.get(f"icmp6-{suffix}")
    if not words:
        return None
    return names[words[0]] if words[0] in names else int(words[0])


def read_spec(node: Node) -> Spec:
    """Protocole et ports d'une application ou d'un terme.

    Raises:
        ValueError: protocole absent, ou valeur non comprise.
    """
    options = node.options(_SPEC)
    words = options.get("protocol")
    if not words:
        msg = "protocole non précisé"
        raise ValueError(msg)
    try:
        protocol = PROTOCOLS[words[0]] if words[0] in PROTOCOLS else int(words[0])
        types = dict(ICMP6_TYPES if protocol == PROTOCOLS["icmp6"] else ICMP_TYPES)
        spec = Spec(
            protocol,
            _ports(options.get("destination-port", [])),
            _ports(options.get("source-port", [])),
            (_icmp(options, "type", types), _icmp(options, "code", {})),
        )
        _service(spec, "service-" + "0" * 24, "contrôle")
    except ValueError as error:
        msg = "protocole ou port non compris"
        raise ValueError(msg) from error
    extra = [key for key in ("rpc-program-number", "uuid", "ether-type") if key in options]
    if not extra:
        return spec
    port = {"rpc-program-number": 111, "uuid": 135}.get(extra[0])
    ports = ((port, port),) if port and protocol in {6, 17} else spec.destinations
    return Spec(protocol, ports, spec.sources, spec.icmp, f"critère {extra[0]} non représenté")


def _service(spec: Spec, element_id: str, name: str) -> ServiceObject:
    return ServiceObject(
        id=element_id,
        name=name,
        protocol=spec.protocol,
        source_ports=tuple(PortRange(start=a, end=b) for a, b in spec.sources),
        destination_ports=tuple(PortRange(start=a, end=b) for a, b in spec.destinations),
        icmp_type=spec.icmp[0],
        icmp_code=spec.icmp[1],
    )


# --- Plages horaires ---------------------------------------------------------------------------


def _date(text: str) -> datetime:
    if not _DATE.match(text):
        msg = "date sans année ou mal formée"
        raise ValueError(msg)
    return datetime.strptime(text, "%Y-%m-%d.%H:%M").replace(tzinfo=UTC)


def read_schedules(ctx: ContextBuilder) -> None:
    """Lit les plages horaires."""
    for node in ctx.root.get("schedulers", "scheduler").active():
        periods = [p for p in node.paths() if p and p[0] != "description"]
        start = end = None
        recurrence: str | None = "; ".join(" ".join(p) for p in periods) or None
        match periods:
            case [["start-date", first, "stop-date", last]]:
                try:
                    start, end, recurrence = _date(first), _date(last), None
                except ValueError:
                    start = end = None
        element_id = ctx.make("schedule", node.word)
        ctx.schedules[node.word] = Schedule(
            id=element_id,
            name=node.word,
            start=start,
            end=end,
            recurrence=recurrence,
            comment=node.value("description"),
            source_ref=ctx.state.source(own_statements([node])),
            vendor_extensions=take(own_statements([node])),
        )
