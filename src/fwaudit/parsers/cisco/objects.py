"""Objets et groupes ASA/FTD vers le NIR (ADR-0018).

Les définitions sont d'abord relevées par nom, puis converties à la demande : un groupe convertit
ses membres. Une définition illisible n'est **jamais** réduite à ce qui en est compris : elle est
conservée telle quelle, et les règles qui la citent visent un groupe opaque.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final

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
from fwaudit.parsers.cisco.blocks import Block
from fwaudit.parsers.cisco.builder import ContextBuilder, Range, source_ext
from fwaudit.vendors.cisco import (
    ALL_PROTOCOLS,
    EXT_ANY,
    EXT_GROUP_TYPE,
    EXT_REFERENCED,
    GROUP_NETWORK,
    GROUP_SERVICE,
    ICMP6_TYPES,
    ICMP_TYPES,
    MAX_PORT,
    PROTOCOLS,
    TYPED_SERVICES,
    port_number,
    protocol_number,
)

PORT_OPERATORS: Final = frozenset({"eq", "neq", "gt", "lt", "range"})
MAX_DEPTH: Final = 50
_HEADS: Final = re.compile(r"^(object|object-group) (network|service|protocol|icmp-type) (\S+)")
TIME_FORMAT: Final = "%H:%M %d %B %Y"


class Words:
    """Lecture d'une commande mot à mot."""

    def __init__(self, words: list[str]) -> None:
        """Prépare la lecture de ``words``."""
        self.words = words
        self.position = 0

    def peek(self, offset: int = 0) -> str:
        """Mot à venir (vide en fin de commande)."""
        index = self.position + offset
        return self.words[index] if index < len(self.words) else ""

    def next(self) -> str:
        """Consomme un mot.

        Raises:
            ValueError: commande incomplète.
        """
        if self.position >= len(self.words):
            msg = "commande incomplète"
            raise ValueError(msg)
        self.position += 1
        return self.words[self.position - 1]

    def rest(self) -> list[str]:
        """Consomme et retourne les mots restants."""
        found = self.words[self.position :]
        self.position = len(self.words)
        return found

    def done(self) -> None:
        """Vérifie que tout a été lu.

        Raises:
            ValueError: mots en trop.
        """
        if self.position < len(self.words):
            msg = f"mot non reconnu : {self.peek()}"
            raise ValueError(msg)


def read_ports(words: Words, protocol: int | None) -> list[Range]:
    """Opérateur de ports (``eq``, ``neq``, ``gt``, ``lt``, ``range``).

    Raises:
        ValueError: opérateur, port ou plage invalide.
    """
    operator = words.next()
    first = port_number(words.next(), protocol)
    match operator:
        case "eq":
            return [(first, first)]
        case "range":
            last = port_number(words.next(), protocol)
            if last < first:
                msg = "plage de ports inversée"
                raise ValueError(msg)
            return [(first, last)]
        case "gt":
            bounds = [(first + 1, MAX_PORT)]
        case "lt":
            bounds = [(0, first - 1)]
        case "neq":
            bounds = [(0, first - 1), (first + 1, MAX_PORT)]
        case _:
            msg = f"opérateur inconnu : {operator}"
            raise ValueError(msg)
    found = [(a, b) for a, b in bounds if 0 <= a <= b]
    if not found:
        msg = "plage de ports vide"
        raise ValueError(msg)
    return found


def icmp_type(word: str, protocol: int) -> int:
    """Type ICMP écrit en chiffres ou par son nom.

    Raises:
        ValueError: type inconnu.
    """
    names = ICMP6_TYPES if protocol == PROTOCOLS["icmp6"] else ICMP_TYPES
    return names[word] if word in names else int(word)


@dataclass
class Definition:
    """Définition d'un nom : nature et blocs qui la portent."""

    kind: str  # « object » ou « object-group »
    family: str  # network, service, protocol, icmp-type
    typed: str  # tcp, udp, tcp-udp, ou vide
    blocks: list[Block] = field(default_factory=list)

    def lines(self) -> list[list[str]]:
        """Sous-commandes, découpées en mots, sans la description."""
        children = [child.split() for block in self.blocks for child in block.children]
        return [words for words in children if words[0] != "description"]

    def comment(self) -> str | None:
        """Description de l'objet."""
        for block in reversed(self.blocks):
            for child in block.children:
                if child.split()[0] == "description":
                    return child.strip().removeprefix("description").strip() or None
        return None


class ObjectReader:
    """Conversion des objets et groupes d'un contexte."""

    def __init__(self, ctx: ContextBuilder, blocks: list[Block]) -> None:
        """Relève les définitions et les alias ``name``."""
        self.ctx = ctx
        self.aliases: dict[str, str] = {}
        self.definitions: dict[tuple[str, str], Definition] = {}
        self.interface_hosts: dict[str, str] = {}
        self._any: set[str] = set()  # objets et groupes de services couvrant tout
        self._ids: dict[tuple[str, str], str] = {}
        self._active: list[tuple[str, str]] = []
        for block in blocks:
            words = block.words
            match = _HEADS.match(block.head)
            if words[0] == "name" and len(words) > 2:  # noqa: PLR2004 - name <adresse> <alias>
                self.aliases[words[2]] = words[1]
            elif match and not _only_nat(block):
                typed = " ".join(words[3:])
                family = GROUP_NETWORK if match[2] == GROUP_NETWORK else GROUP_SERVICE
                key = (family, match[3])
                known = self.definitions.get(key)
                if known is None or (known.kind, known.family, known.typed) != (
                    match[1],
                    match[2],
                    typed,
                ):
                    self.definitions[key] = known = Definition(match[1], match[2], typed)
                known.blocks.append(block)

    def read_all(self) -> None:
        """Convertit toutes les définitions, citées ou non."""
        for family, name in self.definitions:
            if family == GROUP_NETWORK:
                self.address(name)
            else:
                with contextlib.suppress(ValueError):  # illisible : déjà signalé et conservé
                    self.service(name)

    def family_of(self, name: str) -> str:
        """Famille d'un groupe cité sans précision (réseau en priorité)."""
        return GROUP_NETWORK if (GROUP_NETWORK, name) in self.definitions else GROUP_SERVICE

    # --- Adresses ------------------------------------------------------------------------------

    def host(self, word: str) -> str:
        """Adresse d'un hôte, alias ``name`` résolu.

        Raises:
            ValueError: adresse invalide.
        """
        return str(ipaddress.ip_address(self.aliases.get(word, word)))

    def network(self, first: str, words: Words) -> str:
        """Réseau « adresse masque » ou « préfixe/longueur ».

        Raises:
            ValueError: réseau ou masque invalide.
        """
        if "/" in first:
            return str(ipaddress.IPv6Network(first, strict=False))
        return str(ipaddress.IPv4Network(f"{self.host(first)}/{_mask(words.next())}", strict=False))

    def read_address(self, words: Words) -> str:
        """Adresse écrite dans une règle (jamais « any », traité par l'appelant).

        Raises:
            ValueError: écriture non reconnue.
        """
        word = words.next()
        match word:
            case "host":
                return self.ctx.literal_host(self.host(words.next()))
            case "object" | "object-group":
                return self.address(words.next())
            case "any4" | "any6":
                everything = "0.0.0.0/0" if word == "any4" else "::/0"
                return self.ctx.literal(AddressKind.NETWORK, everything, None, word)
            case "interface":
                return self.interface_address(words.next())
        start = words.position - 1
        network = self.network(word, words)
        text = " ".join(words.words[start : words.position])
        return self.ctx.literal(AddressKind.NETWORK, network, None, text)

    def interface_address(self, name: str) -> str:
        """Adresse de l'interface nommée ``name`` (opaque si elle n'est pas connue)."""
        address = self.interface_hosts.get(name)
        if address is None:
            return self.ctx.unresolved(
                f"interface {name}", "adresse d'interface non connue (DHCP ou absente)"
            )
        return self.ctx.literal(AddressKind.HOST, address, None, f"interface {name}")

    def address(self, name: str) -> str:
        """Identifiant de l'objet ou du groupe réseau ``name``."""
        return self._resolve((GROUP_NETWORK, name), self._address_element)

    def _address_element(self, name: str, definition: Definition) -> str:
        if definition.kind == "object":
            obj = self._network_object(name, definition)
            self.ctx.addresses[obj.id] = obj
            return obj.id
        members = tuple(dict.fromkeys(self._network_member(w) for w in definition.lines()))
        group = AddressGroup(
            id=self.ctx.make("address_group", name),
            name=name,
            member_ids=members,
            comment=definition.comment(),
            source_ref=self.ctx.state.source(definition.blocks),
            vendor_extensions=source_ext(definition.blocks),
        )
        self.ctx.address_groups[group.id] = group
        return group.id

    def _network_member(self, line: list[str]) -> str:
        words = Words(line)
        keyword = words.next()
        if keyword == "group-object":
            element_id = self.address(words.next())
        elif keyword == "network-object":
            element_id = self.read_address(words)
        else:
            msg = f"membre non reconnu : {keyword}"
            raise ValueError(msg)
        words.done()
        return element_id

    def _network_object(self, name: str, definition: Definition) -> AddressObject:
        kind, value, end = AddressKind.ANY, None, None
        for line in definition.lines():
            words = Words(line)
            match words.next():
                case "host":
                    kind, value, end = AddressKind.HOST, self.host(words.next()), None
                case "subnet":
                    kind, value, end = AddressKind.NETWORK, self.network(words.next(), words), None
                case "range":
                    kind = AddressKind.RANGE
                    value, end = self.host(words.next()), self.host(words.next())
                case "fqdn":
                    if words.peek() in {"v4", "v6"}:
                        words.next()
                    kind, value, end = AddressKind.FQDN, words.next(), None
                case other:
                    msg = f"sous-commande non reconnue : {other}"
                    raise ValueError(msg)
            words.done()
        if value is None:
            msg = "objet sans valeur"
            raise ValueError(msg)
        return AddressObject(
            id=self.ctx.make("address", name),
            name=name,
            kind=kind,
            value=value,
            value_end=end,
            comment=definition.comment(),
            source_ref=self.ctx.state.source(definition.blocks),
            vendor_extensions=source_ext(definition.blocks),
        )

    # --- Services ------------------------------------------------------------------------------

    def service(self, name: str) -> str:
        """Identifiant de l'objet ou du groupe de services ``name``.

        Raises:
            ValueError: nom inconnu ou définition illisible (la règle qui le cite est conservée).
        """
        element_id = self._resolve((GROUP_SERVICE, name), self._service_element)
        if element_id in self.ctx.address_groups:  # non résolu : un service ne peut être opaque
            msg = f"service « {name} » non défini ou illisible"
            raise ValueError(msg)
        return element_id

    def is_any(self, element_id: str) -> bool:
        """Vrai si le service couvre tout le trafic IP."""
        return element_id in self._any

    def group_type(self, name: str) -> str:
        """Nature du groupe de services : service, tcp, udp, tcp-udp, protocol, icmp-type."""
        definition = self.definitions.get((GROUP_SERVICE, name))
        if definition is None or definition.kind == "object":
            return GROUP_SERVICE
        return definition.typed or definition.family

    def leaves(self, element_id: str) -> list[ServiceObject]:
        """Objets services d'un élément, groupes développés."""
        if element_id in self.ctx.services:
            return [self.ctx.services[element_id]]
        group = self.ctx.service_groups[element_id]
        return [leaf for member in group.member_ids for leaf in self.leaves(member)]

    def _service_element(self, name: str, definition: Definition) -> str:
        if definition.kind == "object":
            return self._service_object(name, definition)
        element_id = self.ctx.make("service_group", name)
        members: list[str] = []
        for line in definition.lines():
            members.extend(self._service_members(line, definition))
        covers = [m for m in members if m == ALL_PROTOCOLS or m in self._any]
        members = [m for m in members if m != ALL_PROTOCOLS]
        extensions = source_ext(definition.blocks)
        extensions[EXT_GROUP_TYPE] = definition.typed or definition.family
        if covers:
            self._any.add(element_id)
            extensions[EXT_ANY] = True
            extensions[EXT_REFERENCED] = True
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id,
            name=name,
            member_ids=tuple(dict.fromkeys(members)),
            comment=definition.comment(),
            source_ref=self.ctx.state.source(definition.blocks),
            vendor_extensions=extensions,
        )
        return element_id

    def _service_members(self, line: list[str], definition: Definition) -> list[str]:
        """Membres décrits par une sous-commande (``ip`` : tout service)."""
        words = Words(line)
        keyword = words.next()
        readers: dict[str, Callable[[Words, Definition], list[str]]] = {
            "group-object": lambda w, _: [self.service(w.next())],
            "service-object": self._service_member,
            "port-object": self._port_member,
            "protocol-object": lambda w, _: [self._protocol(w.next())],
            "icmp-object": self._icmp_member,
        }
        if keyword not in readers:
            msg = f"membre non reconnu : {keyword}"
            raise ValueError(msg)
        found = readers[keyword](words, definition)
        words.done()
        return found

    def _protocol(self, word: str) -> str:
        return ALL_PROTOCOLS if word == ALL_PROTOCOLS else self.ctx.service(protocol_number(word))

    def _service_member(self, words: Words, _definition: Definition) -> list[str]:
        if words.peek() == "object":
            words.next()
            return [self.service(words.next())]
        return self._inline_services(words)

    def _port_member(self, words: Words, definition: Definition) -> list[str]:
        protocols = TYPED_SERVICES.get(definition.typed, ())
        if not protocols:
            msg = "port-object hors d'un groupe tcp ou udp"
            raise ValueError(msg)
        ports = read_ports(words, protocols[0])
        return [self.ctx.service(protocol, (), ports) for protocol in protocols]

    def _icmp_member(self, words: Words, _definition: Definition) -> list[str]:
        protocol = PROTOCOLS["icmp"]
        return [self.ctx.service(protocol, icmp=(icmp_type(words.next(), protocol), None))]

    def _inline_services(self, words: Words) -> list[str]:
        """``<protocole> [source <ports>] [destination <ports>]`` ou ``icmp [type [code]]``."""
        word = words.next()
        if word == ALL_PROTOCOLS:
            return [ALL_PROTOCOLS]
        if word == "tcp-udp":
            sources, destinations = self._port_specs(words, PROTOCOLS["tcp"])
            return [self.ctx.service(p, sources, destinations) for p in TYPED_SERVICES[word]]
        protocol = protocol_number(word)
        if word in {"icmp", "icmp6"}:
            kind = icmp_type(words.next(), protocol) if words.peek() else None
            code = int(words.next()) if words.peek() else None
            return [self.ctx.service(protocol, icmp=(kind, code))]
        sources, destinations = self._port_specs(words, protocol)
        return [self.ctx.service(protocol, sources, destinations)]

    @staticmethod
    def _port_specs(words: Words, protocol: int) -> tuple[list[Range], list[Range]]:
        sources: list[Range] = []
        destinations: list[Range] = []
        while words.peek():
            side = words.peek()
            if side in PORT_OPERATORS:  # ancienne écriture : port destination sans mot-clé
                destinations = read_ports(words, protocol)
                continue
            words.next()
            if side not in {"source", "destination"}:
                msg = f"mot non reconnu : {side}"
                raise ValueError(msg)
            ports = read_ports(words, protocol)
            if side == "source":
                sources = ports
            else:
                destinations = ports
        return sources, destinations

    def _service_object(self, name: str, definition: Definition) -> str:
        """Objet service ; ``service ip`` devient un groupe vide marqué « tout service »."""
        lines = [line for line in definition.lines() if line[0] == "service"]
        if not lines or len(lines) != len(definition.lines()):
            msg = "objet service sans valeur ou non reconnu"
            raise ValueError(msg)
        words = Words(lines[-1][1:])
        found = self._inline_services(words)
        words.done()
        extensions = source_ext(definition.blocks)
        source = self.ctx.state.source(definition.blocks)
        if found == [ALL_PROTOCOLS]:
            element_id = self.ctx.make("service_group", name)
            self._any.add(element_id)
            self.ctx.service_groups[element_id] = ServiceGroup(
                id=element_id,
                name=name,
                comment=definition.comment(),
                source_ref=source,
                vendor_extensions={**extensions, EXT_ANY: True, EXT_REFERENCED: True},
            )
            return element_id
        if len(found) != 1:
            msg = "un objet service ne porte qu'un protocole"
            raise ValueError(msg)
        model = self.ctx.services[found[0]]
        element = model.model_copy(
            update={
                "id": self.ctx.make("service", name),
                "name": name,
                "comment": definition.comment(),
                "source_ref": source,
                "vendor_extensions": extensions,
            }
        )
        self.ctx.services[element.id] = element
        return element.id

    # --- Résolution ----------------------------------------------------------------------------

    def _resolve(self, key: tuple[str, str], build: Callable[[str, Definition], str]) -> str:
        """Convertit une définition une seule fois ; opaque si elle manque ou reste illisible."""
        if key in self._ids:
            return self._ids[key]
        name = key[1]
        definition = self.definitions.get(key)
        if definition is None:
            return self.ctx.unresolved(name, "nom cité mais non défini dans la configuration")
        if key in self._active or len(self._active) > MAX_DEPTH:
            msg = f"groupes imbriqués en boucle : {name}"
            raise ValueError(msg)
        self._active.append(key)
        try:
            self._ids[key] = build(name, definition)
        except (ValueError, KeyError) as error:
            for block in definition.blocks:
                block.used = False
            self._ids[key] = self.ctx.unresolved(
                name, f"définition non comprise ({reason(error)}), conservée telle quelle"
            )
        finally:
            self._active.pop()
        return self._ids[key]


def reason(error: Exception) -> str:
    """Cause courte d'un échec de lecture."""
    return str(error).splitlines()[0][:120] if str(error) else type(error).__name__


def _mask(word: str) -> str:
    """Masque de réseau contigu.

    Raises:
        ValueError: masque non contigu ou masque générique, dont le sens est inversé.
    """
    bits = f"{int(ipaddress.IPv4Address(word)):032b}"
    if "01" in bits:
        msg = f"masque non contigu : {word}"
        raise ValueError(msg)
    return word


def _only_nat(block: Block) -> bool:
    """Vrai pour un bloc ``object network`` qui ne porte que le NAT de l'objet."""
    return bool(block.children) and all(c.split()[0] == "nat" for c in block.children)


# --- Plages horaires --------------------------------------------------------------------------


def read_schedules(ctx: ContextBuilder, blocks: list[Block]) -> dict[str, str]:
    """Plages horaires ``time-range``, par nom."""
    found: dict[str, str] = {}
    for block in blocks:
        words = block.words
        if words[0] != "time-range" or len(words) != 2 or words[1] in found:  # noqa: PLR2004
            continue
        try:
            schedule = _schedule(ctx, words[1], block)
        except ValueError as error:
            ctx.state.issue(
                Severity.WARNING,
                "schedule.unreadable",
                f"Plage horaire « {words[1]} » non comprise ({reason(error)}).",
            )
            continue
        ctx.schedules[schedule.id] = schedule
        found[words[1]] = schedule.id
    return found


def _schedule(ctx: ContextBuilder, name: str, block: Block) -> Schedule:
    dates: dict[str, Any] = {}
    recurrence: list[str] = []
    for child in block.children:
        words = child.split()
        if words[0] == "periodic":
            recurrence.append(" ".join(words[1:]))
        elif words[0] == "absolute":
            dates = _absolute(words[1:])
        else:
            msg = f"sous-commande non reconnue : {words[0]}"
            raise ValueError(msg)
    return Schedule(
        id=ctx.make("schedule", name),
        name=name,
        start=dates.get("start"),
        end=dates.get("end"),
        recurrence="; ".join(recurrence) or None,
        source_ref=ctx.state.source([block]),
        vendor_extensions=source_ext([block]),
    )


def _absolute(words: list[str]) -> dict[str, datetime]:
    """``start HH:MM JJ Mois AAAA end HH:MM JJ Mois AAAA`` (heure de l'équipement, lue en UTC)."""
    dates: dict[str, datetime] = {}
    step = 5
    for index in range(0, len(words), step):
        part = words[index : index + step]
        if part[0] not in {"start", "end"}:
            msg = f"mot non reconnu : {part[0]}"
            raise ValueError(msg)
        dates[part[0]] = datetime.strptime(" ".join(part[1:]), TIME_FORMAT).replace(tzinfo=UTC)
    return dates


def port_ranges(ports: tuple[PortRange, ...]) -> list[Range]:
    """Plages d'un objet service, sous forme de couples."""
    return [(p.start, p.end) for p in ports]
