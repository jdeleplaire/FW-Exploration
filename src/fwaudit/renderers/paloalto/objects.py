"""Rendu PAN-OS des objets : adresses, groupes, services, groupes de services, plages horaires."""

from __future__ import annotations

from collections.abc import Iterable

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model.base import NirElement
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    PortRange,
    Schedule,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.policy import Context
from fwaudit.model.report import Severity
from fwaudit.renderers.paloalto.tree import Names, RenderState, child, entry, members, text
from fwaudit.vendors.paloalto import (
    EXT_LITERAL,
    EXT_PREDEFINED,
    EXT_RECURRENCE_XML,
    EXT_SCOPE,
    EXT_UNRESOLVED,
    EXT_VALUE,
    SERVICE_PROTOCOLS,
    SHARED,
)

PROTOCOL_TAGS = {number: tag for tag, number in SERVICE_PROTOCOLS.items()}
_NOT_RENDERED = (EXT_LITERAL, EXT_PREDEFINED, EXT_UNRESOLVED)


def unsupported(element: NirElement) -> str | None:
    """Raison pour laquelle un objet d'un autre constructeur ne peut pas être écrit."""
    if isinstance(element, ServiceObject) and element.protocol not in PROTOCOL_TAGS:
        return f"service du protocole IP {element.protocol} (une application PAN-OS le remplace)"
    if isinstance(element, AddressGroup) and element.dynamic_filter is not None:
        return "groupe dynamique ou défini hors de la configuration"
    return None


def is_shared(element: NirElement) -> bool:
    """Vrai si l'élément provient de ``<shared>``."""
    return element.vendor_extensions.get(EXT_SCOPE) == SHARED


def renderable(element: NirElement) -> bool:
    """Faux pour les éléments implicites (littéraux, prédéfinis, non résolus)."""
    return not any(element.vendor_extensions.get(key) for key in _NOT_RENDERED)


def address_value(address: AddressObject) -> tuple[str, str]:
    """Balise et valeur PAN-OS d'un objet adresse."""
    original = address.vendor_extensions.get(EXT_VALUE)
    match address.kind:
        case AddressKind.HOST | AddressKind.NETWORK:
            return "ip-netmask", str(original) if original is not None else str(address.value)
        case AddressKind.RANGE:
            return "ip-range", f"{address.value}-{address.value_end}"
        case AddressKind.FQDN:
            return "fqdn", str(address.value)
        case AddressKind.WILDCARD:
            return "ip-wildcard", f"{address.value}/{address.value_end}"
        case _:
            return "ip-netmask", "0.0.0.0/0"


def ports(ranges: Iterable[PortRange]) -> str:
    """Liste de ports PAN-OS (``80,8080-8090``)."""
    return ",".join(str(r.start) if r.start == r.end else f"{r.start}-{r.end}" for r in ranges)


def render_address(parent: Element, address: AddressObject, state: RenderState) -> None:
    """Ajoute une entrée ``address``."""
    tag, value = address_value(address)
    if address.kind == AddressKind.ANY:
        state.issue(
            Severity.LOSS,
            "address.any",
            f"Objet « {address.name} » (toute adresse) rendu en 0.0.0.0/0 : IPv6 non couvert.",
            address.id,
        )
    node = entry(parent, address, description=False)
    xml.sub_element(node, tag, value)
    text(node, "description", address.comment)


def render_service(parent: Element, service: ServiceObject, state: RenderState) -> None:
    """Ajoute une entrée ``service`` (TCP, UDP ou SCTP uniquement)."""
    tag = PROTOCOL_TAGS.get(service.protocol)
    if tag is None:
        state.issue(
            Severity.LOSS,
            "service.protocol",
            f"Service « {service.name} » (protocole {service.protocol}) sans équivalent "
            "d'objet service PAN-OS : non rendu.",
            service.id,
        )
        return
    node = entry(parent, service)
    proto = xml.sub_element(xml.sub_element(node, "protocol"), tag)
    xml.sub_element(proto, "port", ports(service.destination_ports) or "0-65535")
    if service.source_ports:
        xml.sub_element(proto, "source-port", ports(service.source_ports))


def render_schedule(parent: Element, schedule: Schedule, state: RenderState) -> None:
    """Ajoute une entrée ``schedule`` à partir de sa définition PAN-OS conservée."""
    node = entry(parent, schedule)
    if schedule.recurrence is None and schedule.start is None:
        return
    if schedule.recurrence and schedule.vendor_extensions.get(EXT_RECURRENCE_XML):
        try:
            node.append(xml.parse_bytes(schedule.recurrence.encode()))
        except ValidationError:
            pass
        else:
            return
    state.issue(
        Severity.LOSS,
        "schedule.definition",
        f"Plage horaire « {schedule.name} » : définition non transposable en PAN-OS, à ressaisir.",
        schedule.id,
    )


def render_objects(
    parent: Element, ctx: Context, names: Names, state: RenderState, *, shared: bool
) -> None:
    """Écrit les objets d'un contexte (partagés ou locaux) sous ``parent``."""
    selected = [e for e in _objects(ctx) if renderable(e) and is_shared(e) == shared]
    for element in selected:
        match element:
            case AddressObject():
                render_address(child(parent, "address"), element, state)
            case ServiceObject():
                render_service(child(parent, "service"), element, state)
            case Schedule():
                render_schedule(child(parent, "schedule"), element, state)
            case AddressGroup():
                node = entry(child(parent, "address-group"), element)
                if element.dynamic_filter is not None:
                    text(xml.sub_element(node, "dynamic"), "filter", element.dynamic_filter)
                else:
                    members(node, "static", [names.of(m) for m in element.member_ids])
            case ServiceGroup():
                node = entry(child(parent, "service-group"), element)
                members(node, "members", [names.of(m) for m in element.member_ids])


def _objects(ctx: Context) -> list[NirElement]:
    """Objets d'un contexte dans l'ordre d'écriture."""
    return [
        *ctx.addresses,
        *ctx.services,
        *ctx.schedules,
        *ctx.address_groups,
        *ctx.service_groups,
    ]
