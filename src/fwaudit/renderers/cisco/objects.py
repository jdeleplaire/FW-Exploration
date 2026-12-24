"""Rendu ASA des objets, groupes et plages horaires (ADR-0018)."""

from __future__ import annotations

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
from fwaudit.model.services import ICMP_PROTOCOLS
from fwaudit.renderers.cisco.state import Output, Section
from fwaudit.vendors.cisco import (
    EXT_ANY,
    EXT_GROUP_TYPE,
    EXT_IMPLICIT,
    EXT_LITERAL,
    GROUP_ICMP,
    GROUP_PROTOCOL,
    GROUP_SERVICE,
    MAX_PORT,
    PROTOCOL_NAMES,
    TYPED_SERVICES,
    netmask,
    source_lines,
)

ANY: Final = "any"
ALL_PORTS: Final = (0, MAX_PORT)
MONTHS: Final = (
    *("January", "February", "March", "April", "May", "June"),
    *("July", "August", "September", "October", "November", "December"),
)


def protocol_word(protocol: int) -> str:
    """Nom ou numéro d'un protocole."""
    return PROTOCOL_NAMES.get(protocol, str(protocol))


def port_words(ports: PortRange) -> str:
    """Opérateur de port (vide si tous les ports sont couverts)."""
    if (ports.start, ports.end) == ALL_PORTS:
        return ""
    if ports.start == ports.end:
        return f"eq {ports.start}"
    return f"range {ports.start} {ports.end}"


def icmp_words(service: ServiceObject) -> str:
    """Type et code ICMP."""
    return " ".join(str(v) for v in (service.icmp_type, service.icmp_code) if v is not None)


def _port_choices(ranges: tuple[PortRange, ...]) -> list[str]:
    return [port_words(r) for r in ranges] or [""]


def service_lines(service: ServiceObject) -> list[str]:
    """Écritures ``<protocole> [source …] [destination …]`` couvrant exactement un service."""
    word = protocol_word(service.protocol)
    if service.protocol in ICMP_PROTOCOLS:
        return [f"{word} {icmp_words(service)}".strip()]
    lines = []
    for source in _port_choices(service.source_ports):
        for destination in _port_choices(service.destination_ports):
            parts = [word]
            if source:
                parts.append(f"source {source}")
            if destination:
                parts.append(f"destination {destination}")
            lines.append(" ".join(parts))
    return lines


class ObjectWriter:
    """Écriture des objets d'un contexte et désignation de ces objets dans les règles."""

    def __init__(self, output: Output) -> None:
        """Prépare l'écriture."""
        self.output = output
        self._auxiliary: dict[tuple[str, tuple[str, ...]], str] = {}
        self._writable: dict[str, bool] = {}
        self._demoted: set[str] = set()  # groupes typés devenus de simples groupes de services

    def write(self) -> None:
        """Écrit les objets, puis les groupes, puis les plages horaires."""
        context = self.output.context
        for address in context.addresses:
            self._emit(address, Section.OBJECT, self._address_text(address))
        for service in context.services:
            section = Section.OBJECT if len(service_lines(service)) == 1 else Section.GROUP
            self._emit(service, section, self._service_text(service))
        for group in _members_first(context.address_groups):
            self._emit(group, Section.GROUP, self._address_group_text(group))
        for services in _members_first(context.service_groups):
            self._emit(services, Section.GROUP, self._service_group_text(services))
        for schedule in context.schedules:
            self._emit(schedule, Section.SCHEDULE, self._schedule_text(schedule))

    def _emit(
        self,
        element: AddressObject | AddressGroup | ServiceObject | ServiceGroup | Schedule,
        section: Section,
        text: str | None,
    ) -> None:
        if self.output.unchanged(element):
            self.output.original(element, section)
        elif text is not None and not element.vendor_extensions.get(EXT_IMPLICIT):
            self.output.replace(element, section, text)

    # --- Peut-on l'écrire ? --------------------------------------------------------------------

    def writable(self, element_id: str) -> bool:
        """Vrai si l'élément a un équivalent ASA exact."""
        if element_id not in self._writable:
            self._writable[element_id] = False  # coupe un éventuel cycle
            self._writable[element_id] = self._is_writable(element_id)
        return self._writable[element_id]

    def _is_writable(self, element_id: str) -> bool:
        element = self.output.elements.get(element_id)
        if element is None:
            return False
        if source_lines(element):
            return True
        if isinstance(element, AddressObject):
            return element.kind is not AddressKind.WILDCARD and "*" not in (element.value or "")
        if isinstance(element, AddressGroup | ServiceGroup):
            return bool(element.member_ids) and all(map(self.writable, element.member_ids))
        return True

    # --- Textes --------------------------------------------------------------------------------

    def _lost(self, element: AddressObject | AddressGroup | ServiceGroup, why: str) -> None:
        if not any(element.vendor_extensions.get(k) for k in (EXT_IMPLICIT, "cisco.unresolved")):
            self.output.state.issue(
                Severity.LOSS, "object.unsupported", f"« {element.name} » : {why}.", element.id
            )

    def _address_text(self, address: AddressObject) -> str | None:
        if address.kind is AddressKind.ANY:
            return None  # « any » est écrit directement dans les règles
        if address.kind is AddressKind.WILDCARD:
            self._lost(address, "masque générique sans équivalent dans un objet ASA, non écrit")
            return None
        value = address.value or ""
        if "*" in value:
            self._lost(address, "domaine générique sans équivalent dans un objet ASA, non écrit")
            return None
        body = {
            AddressKind.HOST: f"host {value}",
            AddressKind.RANGE: f"range {value} {address.value_end}",
            AddressKind.FQDN: f"fqdn {value}",
        }.get(address.kind)
        body = body or f"subnet {netmask(value)}"
        return self._block("object network", address.id, body, comment=address.comment)

    def _block(self, head: str, element_id: str, *lines: str, comment: str | None = None) -> str:
        """Commande et sous-commandes, description comprise."""
        parts = [f"{head} {self.output.name(element_id)}", *(f" {line}" for line in lines)]
        if comment:
            parts.append(f" description {' '.join(comment.split())[:200]}")
        return "\n".join(parts)

    def _address_group_text(self, group: AddressGroup) -> str | None:
        if not self.writable(group.id):
            self._lost(group, "groupe dynamique, vide ou à membre non convertible, non écrit")
            return None
        lines = [line for member in group.member_ids for line in self._address_member(member)]
        return self._block("object-group network", group.id, *lines, comment=group.comment)

    def _address_member(self, element_id: str) -> list[str]:
        element = self.output.elements[element_id]
        if isinstance(element, AddressGroup):
            return [f"group-object {self.output.name(element_id)}"]
        if isinstance(element, AddressObject) and element.kind is AddressKind.ANY:
            return ["network-object 0.0.0.0 0.0.0.0", "network-object ::/0"]
        inline = self._inline_address(element_id)
        return [f"network-object {inline or f'object {self.output.name(element_id)}'}"]

    def _inline_address(self, element_id: str) -> str | None:
        """Écriture en clair d'une adresse implicite."""
        element = self.output.elements[element_id]
        if not isinstance(element, AddressObject):
            return None
        if not element.vendor_extensions.get(EXT_IMPLICIT):
            return None
        literal = str(element.vendor_extensions.get(EXT_LITERAL, ""))
        if literal.startswith(("interface ", "any")):
            return literal
        if element.kind is AddressKind.HOST:
            return f"host {element.value}"
        return netmask(element.value or "")

    def _service_text(self, service: ServiceObject) -> str:
        lines = service_lines(service)
        if len(lines) == 1:
            return self._block(
                "object service", service.id, f"service {lines[0]}", comment=service.comment
            )
        members = [f"service-object {line}" for line in lines]
        return self._block("object-group service", service.id, *members, comment=service.comment)

    def _service_group_text(self, group: ServiceGroup) -> str | None:
        if group.vendor_extensions.get(EXT_ANY):
            return self._block("object-group service", group.id, "service-object ip")
        if not self.writable(group.id):
            self._lost(group, "groupe de services vide ou à membre non convertible, non écrit")
            return None
        kind = self._kind(group)
        head, lines = self._typed_lines(group, kind)
        if lines is None:  # le groupe ne respecte plus sa nature d'origine
            self._demoted.add(group.id)
            head = "object-group service"
            lines = [line for member in group.member_ids for line in self._service_member(member)]
        text = self._block(head, group.id, *lines, comment=group.comment)
        if kind in TYPED_SERVICES and group.id not in self._demoted:
            first, _, rest = text.partition("\n")
            text = f"{first} {kind}\n{rest}"
        return text

    def _kind(self, group: NirElement) -> str:
        """Nature du groupe de services tel qu'il est écrit."""
        if group.id in self._demoted:
            return GROUP_SERVICE
        return str(group.vendor_extensions.get(EXT_GROUP_TYPE, GROUP_SERVICE))

    def _typed_lines(self, group: ServiceGroup, kind: str) -> tuple[str, list[str] | None]:
        """Membres d'un groupe typé (ports, protocoles, types ICMP), s'ils le permettent encore."""
        leaves = self.output.leaves(group.id)
        if kind in {"tcp", "udp"}:
            protocol = TYPED_SERVICES[kind][0]
            fits = all(
                leaf.protocol == protocol and not leaf.source_ports and leaf.destination_ports
                for leaf in leaves
            )
            lines = [f"port-object {port_words(r)}" for s in leaves for r in s.destination_ports]
            return "object-group service", lines if fits and all(map(_not_empty, lines)) else None
        if kind == GROUP_PROTOCOL:
            fits = all(not leaf.source_ports and not leaf.destination_ports for leaf in leaves)
            lines = [f"protocol-object {protocol_word(leaf.protocol)}" for leaf in leaves]
            return "object-group protocol", lines if fits else None
        if kind == GROUP_ICMP:
            fits = all(leaf.protocol == 1 and leaf.icmp_code is None for leaf in leaves)
            lines = [f"icmp-object {leaf.icmp_type}" for leaf in leaves]
            typed = all(leaf.icmp_type is not None for leaf in leaves)
            return "object-group icmp-type", lines if fits and typed else None
        return "object-group service", None

    def _service_member(self, element_id: str) -> list[str]:
        """Membre d'un ``object-group service`` sans type."""
        element = self.output.elements[element_id]
        if isinstance(element, ServiceObject):
            single = len(service_lines(element)) == 1
            if single and not element.vendor_extensions.get(EXT_IMPLICIT):
                return [f"service-object object {self.output.name(element_id)}"]
            return [f"service-object {line}" for line in service_lines(element)]
        if element.vendor_extensions.get(EXT_ANY):
            return ["service-object ip"]
        if self._kind(element) == GROUP_SERVICE:
            return [f"group-object {self.output.name(element_id)}"]
        leaves = self.output.leaves(element_id)
        return [f"service-object {line}" for leaf in leaves for line in service_lines(leaf)]

    def _schedule_text(self, schedule: Schedule) -> str | None:
        """Plage ponctuelle ; une récurrence d'un autre constructeur n'est pas traduite."""
        if not self.schedulable(schedule.id):
            return None
        lines = ["absolute"] if schedule.start or schedule.end else []
        for word, date in (("start", schedule.start), ("end", schedule.end)):
            if date is not None:
                month = MONTHS[date.month - 1]
                lines[0] += f" {word} {date:%H:%M} {date.day:02d} {month} {date.year}"
        if schedule.recurrence:
            lines.extend(f"periodic {item}" for item in schedule.recurrence.split("; "))
        return self._block("time-range", schedule.id, *lines)

    def schedulable(self, schedule_id: str) -> bool:
        """Vrai si la plage horaire a un équivalent ASA."""
        schedule = self.output.elements.get(schedule_id)
        if not isinstance(schedule, Schedule):
            return False
        if source_lines(schedule):
            return True
        return schedule.recurrence is None and bool(schedule.start or schedule.end)

    # --- Désignation dans une règle ------------------------------------------------------------

    def address_words(self, refs: RefList) -> str | None:
        """Adresses d'une règle ; ``None`` si l'une d'elles n'a pas d'équivalent."""
        if refs == ANY or any(self._is_any_address(ref) for ref in refs):
            return ANY
        if not all(map(self.writable, refs)):
            return None
        if len(refs) == 1:
            element = self.output.elements[refs[0]]
            if isinstance(element, AddressGroup):
                return f"object-group {self.output.name(refs[0])}"
            return self._inline_address(refs[0]) or f"object {self.output.name(refs[0])}"
        lines = [line for ref in refs for line in self._address_member(ref)]
        return f"object-group {self.auxiliary('network', lines)}"

    def _is_any_address(self, element_id: str) -> bool:
        element = self.output.elements.get(element_id)
        return isinstance(element, AddressObject) and element.kind is AddressKind.ANY

    def service_words(self, refs: RefList) -> tuple[str, str, str] | None:
        """Protocole, ports source et ports destination d'une règle ; ``None`` si impossible."""
        if refs == ANY or any(self._is_any_service(ref) for ref in refs):
            return "ip", "", ""
        if not all(map(self.writable, refs)):
            return None
        if len(refs) == 1:
            single = self._single_service(refs[0])
            if single is not None:
                return single
        lines = [line for ref in refs for line in self._service_member(ref)]
        return f"object-group {self.auxiliary('service', lines)}", "", ""

    def _is_any_service(self, element_id: str) -> bool:
        element = self.output.elements.get(element_id)
        return element is not None and bool(element.vendor_extensions.get(EXT_ANY))

    def _single_service(self, element_id: str) -> tuple[str, str, str] | None:
        """Écriture directe d'un service ; ``None`` s'il faut un groupe auxiliaire."""
        element = self.output.elements[element_id]
        name = self.output.name(element_id)
        if isinstance(element, ServiceGroup):
            kind = self._kind(element)
            port_group = ("", f"object-group {name}")
            return {
                GROUP_SERVICE: (f"object-group {name}", "", ""),
                GROUP_PROTOCOL: (f"object-group {name}", "", ""),
                GROUP_ICMP: ("icmp", *port_group),
                "tcp": ("tcp", *port_group),
                "udp": ("udp", *port_group),
            }.get(kind)
        if not isinstance(element, ServiceObject):
            return None
        single = len(service_lines(element)) == 1
        if not element.vendor_extensions.get(EXT_IMPLICIT):
            return f"{'object' if single else 'object-group'} {name}", "", ""
        return self._inline_service(element) if single else None

    @staticmethod
    def _inline_service(service: ServiceObject) -> tuple[str, str, str]:
        """Service écrit en clair dans la règle."""
        word = protocol_word(service.protocol)
        if service.protocol in ICMP_PROTOCOLS:
            return word, "", icmp_words(service)
        ports = (service.source_ports, service.destination_ports)
        source, destination = (_port_choices(ranges)[0] for ranges in ports)
        return word, source, destination

    def auxiliary(self, family: str, lines: list[str]) -> str:
        """Groupe créé pour une règle qui cite plusieurs éléments (réutilisé s'il existe déjà)."""
        key = (family, tuple(lines))
        if key not in self._auxiliary:
            taken = set(self.output.names.values()) | set(self._auxiliary.values())
            prefix = "FWAUDIT_NET" if family == "network" else "FWAUDIT_SVC"
            number = 1
            while f"{prefix}_{number}" in taken:
                number += 1
            name = f"{prefix}_{number}"
            self._auxiliary[key] = name
            body = "\n".join(f" {line}" for line in lines)
            self.output.new(Section.GROUP, f"object-group {family} {name}\n{body}")
        return self._auxiliary[key]


def _not_empty(line: str) -> bool:
    return line != "port-object "


def _members_first[T: AddressGroup | ServiceGroup](groups: tuple[T, ...]) -> list[T]:
    """Groupes, chacun après ceux qu'il cite (ordre exigé par ``group-object``)."""
    by_id = {group.id: group for group in groups}
    ordered: dict[str, T] = {}

    def visit(group: T) -> None:
        for member in group.member_ids:
            if member in by_id and member not in ordered:
                visit(by_id[member])
        ordered[group.id] = group

    for group in groups:
        if group.id not in ordered:
            visit(group)
    return list(ordered.values())
