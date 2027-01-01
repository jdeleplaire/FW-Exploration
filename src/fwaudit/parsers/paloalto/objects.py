"""Objets PAN-OS : adresses, groupes d'adresses, services, groupes de services, plages horaires."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, OriginLevel, make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    PortRange,
    Schedule,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, Namespace, ParseState, address_value
from fwaudit.parsers.paloalto.catalog import parse_catalog, parse_catalog_groups
from fwaudit.parsers.paloalto.walker import Walker, extra_attributes, fragment
from fwaudit.vendors.paloalto import (
    EXT_ATTRIBUTES,
    EXT_PREDEFINED,
    EXT_RECURRENCE_XML,
    EXT_UNRESOLVED,
    EXT_VALUE,
    PREDEFINED_SERVICES,
    SERVICE_PROTOCOLS,
)

ADDRESS_TAGS = ("ip-netmask", "ip-range", "fqdn", "ip-wildcard")
#: Format des bornes d'une plage horaire ponctuelle.
_SCHEDULE_TIME: Final = "%Y/%m/%d@%H:%M"


def common_fields(
    state: ParseState, entry: Element, extensions: dict[str, JsonValue]
) -> dict[str, Any]:
    """Champs communs d'un élément : nom, commentaire, étiquettes, origine, attributs."""
    walker = state.walker
    attributes = extra_attributes(entry)
    merged = dict(extensions)
    if attributes:
        merged[EXT_ATTRIBUTES] = dict(attributes)
    return {
        "name": entry.get("name", ""),
        "comment": walker.text(entry, "description"),
        "tags": tuple(walker.members(entry, "tag") or ()),
        "source_ref": state.source(entry),
        "origin": state.provenance(entry),
        "vendor_extensions": merged,
    }


def parse_ports(raw: str) -> tuple[PortRange, ...]:
    """Convertit une liste de ports PAN-OS (``80,8080-8090``).

    Raises:
        ValueError: port invalide.
    """
    ranges: list[PortRange] = []
    for part in raw.split(","):
        start, _, end = part.strip().partition("-")
        ranges.append(PortRange(start=int(start), end=int(end or start)))
    return tuple(ranges)


def _invalid(state: ParseState, entry: Element, feature: str, error: ValueError) -> None:
    """Rend une entrée invalide au statut de bloc non analysé et la signale."""
    state.walker.release(entry)
    state.issue(
        Severity.WARNING,
        feature,
        f"Entrée « {entry.get('name')} » invalide, conservée sans analyse : "
        f"{str(error).splitlines()[0]}",
    )


def parse_address(
    state: ParseState, ctx: ContextBuilder, entry: Element, shared: bool
) -> AddressObject | None:
    """Objet adresse, ou ``None`` si l'entrée est invalide (devient un bloc non analysé)."""
    tag = next((t for t in ADDRESS_TAGS if entry.find(t) is not None), None)
    try:
        if tag is None:
            raise ValueError("aucune valeur d'adresse reconnue")
        raw = state.walker.text(entry, tag) or ""
        value = address_value(tag, raw)
        extensions = ctx.scope_extensions(shared)
        if value.original is not None:
            extensions[EXT_VALUE] = value.original
        fields = common_fields(state, entry, extensions)
        return AddressObject(
            id=make_id("address", ctx.scope(shared), fields["name"]),
            kind=value.kind,
            value=value.value,
            value_end=value.value_end,
            **fields,
        )
    except ValueError as error:
        _invalid(state, entry, "address.invalid", error)
        return None


def parse_service(
    state: ParseState, ctx: ContextBuilder, entry: Element, shared: bool
) -> ServiceObject | None:
    """Objet service TCP, UDP ou SCTP, ou ``None`` si l'entrée est invalide."""
    walker = state.walker
    protocol_node = walker.child(entry, "protocol")
    try:
        if protocol_node is None or len(protocol_node) != 1:
            raise ValueError("un et un seul protocole attendu")
        proto = protocol_node[0]
        if str(proto.tag) not in SERVICE_PROTOCOLS:
            raise ValueError(f"protocole non pris en charge : {proto.tag!s}")
        walker.visit(proto)
        destination = walker.text(proto, "port")
        if not destination:
            raise ValueError("port de destination absent ou illisible")
        source = walker.text(proto, "source-port")
        fields = common_fields(state, entry, ctx.scope_extensions(shared))
        return ServiceObject(
            id=make_id("service", ctx.scope(shared), fields["name"]),
            protocol=SERVICE_PROTOCOLS[str(proto.tag)],
            destination_ports=parse_ports(destination),
            source_ports=parse_ports(source) if source else (),
            **fields,
        )
    except ValueError as error:
        _invalid(state, entry, "service.invalid", error)
        return None


def _schedule_bounds(node: Element) -> tuple[datetime | None, datetime | None]:
    """Début et fin d'une plage ponctuelle, à l'heure de l'équipement (fuseau non précisé).

    Absents pour une plage récurrente, ou si une seule des périodes est illisible.
    """
    starts: list[datetime] = []
    ends: list[datetime] = []
    for member in node.iterfind("non-recurring/member"):
        start, _, end = (member.text or "").strip().partition("-")
        try:
            starts.append(datetime.strptime(start, _SCHEDULE_TIME))
            ends.append(datetime.strptime(end, _SCHEDULE_TIME))
        except ValueError:
            return None, None
    return min(starts, default=None), max(ends, default=None)


def parse_schedule(
    state: ParseState, ctx: ContextBuilder, entry: Element, shared: bool
) -> Schedule:
    """Plage horaire : définition PAN-OS conservée telle quelle, bornes lues si ponctuelle."""
    node = entry.find("schedule-type")
    extensions = ctx.scope_extensions(shared)
    recurrence = None
    start = end = None
    if node is not None:
        start, end = _schedule_bounds(node)
        state.walker.consume(node)
        recurrence = fragment(node)
        extensions[EXT_RECURRENCE_XML] = True
    fields = common_fields(state, entry, extensions)
    return Schedule(
        id=make_id("schedule", ctx.scope(shared), fields["name"]),
        start=start,
        end=end,
        recurrence=recurrence,
        **fields,
    )


def parse_objects(state: ParseState, ctx: ContextBuilder, container: Element, shared: bool) -> None:
    """Analyse les objets d'un conteneur (``<shared>`` ou une entrée de vsys).

    Les objets simples sont construits d'abord, puis tous les noms de groupes sont enregistrés
    avant la résolution des membres (un groupe peut citer un groupe défini plus loin).
    """
    parse_simple_objects(state, ctx, container, shared)
    parse_groups(state, ctx, container, shared)


def parse_simple_objects(
    state: ParseState, ctx: ContextBuilder, container: Element, shared: bool
) -> None:
    """Analyse les objets d'un conteneur qui ne citent aucun autre objet (sans les groupes)."""
    walker = state.walker
    parse_catalog(state, ctx, container, shared)
    names = ctx.address_names.shared if shared else ctx.address_names.local
    for entry in walker.entries(container, "address", attributes=True):
        address = parse_address(state, ctx, entry, shared)
        if address is not None:
            ctx.addresses.append(address)
            names[address.name] = address.id
    service_names = ctx.service_names.shared if shared else ctx.service_names.local
    for entry in walker.entries(container, "service", attributes=True):
        service = parse_service(state, ctx, entry, shared)
        if service is not None:
            ctx.services.append(service)
            service_names[service.name] = service.id
    schedule_names = ctx.schedule_names.shared if shared else ctx.schedule_names.local
    for entry in walker.entries(container, "schedule", attributes=True):
        schedule = parse_schedule(state, ctx, entry, shared)
        ctx.schedules.append(schedule)
        schedule_names[schedule.name] = schedule.id


def parse_groups(state: ParseState, ctx: ContextBuilder, container: Element, shared: bool) -> None:
    """Analyse les groupes d'un conteneur.

    Les membres sont résolus dans l'espace de noms courant du contexte : appelée après les objets
    simples de tous les niveaux (Panorama), elle résout comme le pare-feu, le niveau le plus bas
    l'emportant.
    """
    _parse_address_groups(state, ctx, container, shared)
    _parse_service_groups(state, ctx, container, shared)
    parse_catalog_groups(state, ctx, container, shared)


def _parse_address_groups(
    state: ParseState, ctx: ContextBuilder, container: Element, shared: bool
) -> None:
    walker = state.walker
    entries = list(walker.entries(container, "address-group", attributes=True))
    names = ctx.address_names.shared if shared else ctx.address_names.local
    for entry in entries:
        names[entry.get("name", "")] = make_id(
            "address_group", ctx.scope(shared), entry.get("name", "")
        )
    lookup = Namespace(shared=ctx.address_names.shared) if shared else ctx.address_names
    for entry in entries:
        if not _readable_group(entry, "static"):
            ctx.address_groups.append(_opaque_group(state, ctx, entry, names))
            continue
        static = walker.members(entry, "static")
        dynamic = walker.path(entry, "dynamic")
        dynamic_filter = walker.text(dynamic, "filter") if dynamic is not None else None
        members = tuple(ctx.address_ref(m, lookup) for m in static or ())
        fields = common_fields(state, entry, ctx.scope_extensions(shared))
        ctx.address_groups.append(
            AddressGroup(
                id=names[fields["name"]],
                member_ids=members,
                dynamic_filter=dynamic_filter,
                **fields,
            )
        )


def _parse_service_groups(
    state: ParseState, ctx: ContextBuilder, container: Element, shared: bool
) -> None:
    walker = state.walker
    entries = list(walker.entries(container, "service-group", attributes=True))
    names = ctx.service_names.shared if shared else ctx.service_names.local
    for entry in entries:
        names[entry.get("name", "")] = make_id(
            "service_group", ctx.scope(shared), entry.get("name", "")
        )
    lookup = Namespace(shared=ctx.service_names.shared) if shared else ctx.service_names
    for entry in entries:
        if not _readable_group(entry, "members"):
            walker.release(entry)
            ctx.service_groups.append(
                ServiceGroup(
                    id=names[entry.get("name", "")],
                    name=entry.get("name", ""),
                    origin=state.provenance(entry),
                    vendor_extensions={EXT_UNRESOLVED: True},
                )
            )
            state.issue(
                Severity.BLOCKING,
                "service-group.unreadable",
                f"Groupe de services « {entry.get('name')} » illisible : conservé tel quel.",
            )
            continue
        members = tuple(ctx.service_ref(m, lookup) for m in walker.members(entry, "members") or ())
        fields = common_fields(state, entry, ctx.scope_extensions(shared))
        ctx.service_groups.append(
            ServiceGroup(id=names[fields["name"]], member_ids=members, **fields)
        )


def _readable_group(entry: Element, tag: str) -> bool:
    """Vrai si la liste de membres ``tag`` d'un groupe est absente ou lisible."""
    return entry.find(tag) is None or Walker.readable_members(entry, tag)


def _opaque_group(
    state: ParseState, ctx: ContextBuilder, entry: Element, names: dict[str, str]
) -> AddressGroup:
    """Groupe d'adresses illisible : opaque (jamais vide), conservé tel quel et signalé."""
    name = entry.get("name", "")
    state.walker.release(entry)
    state.issue(
        Severity.WARNING,
        "address-group.unreadable",
        f"Groupe d'adresses « {name} » illisible : conservé tel quel, traité comme opaque.",
    )
    return AddressGroup(
        id=names[name],
        name=name,
        origin=state.provenance(entry),
        dynamic_filter=f"unresolved:{name}",
        vendor_extensions={EXT_UNRESOLVED: True},
    )


def add_predefined_services(ctx: ContextBuilder) -> None:
    """Ajoute les services prédéfinis PAN-OS, à appeler avant l'analyse des objets.

    Ils sont marqués ``paloalto.predefined`` et ne sont jamais réécrits par le renderer. Un objet
    de même nom défini par la configuration les masque (il remplace l'entrée de la table).
    """
    for name, (protocol, ports) in PREDEFINED_SERVICES.items():
        element_id = make_id("service", f"{ctx.context_id}/predefined", name)
        ctx.services.append(
            ServiceObject(
                id=element_id,
                name=name,
                protocol=protocol,
                destination_ports=tuple(PortRange(start=a, end=b) for a, b in ports),
                origin=Origin(level=OriginLevel.PREDEFINED),
                vendor_extensions={EXT_PREDEFINED: True},
            )
        )
        ctx.service_names.shared[name] = element_id
