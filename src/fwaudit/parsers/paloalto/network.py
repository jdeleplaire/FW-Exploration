"""Réseau PAN-OS : zones, interfaces, routes statiques, profils de gestion d'interface."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, make_id
from fwaudit.model.objects import Interface, Zone
from fwaudit.model.policy import AdminService, Route
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.objects import common_fields
from fwaudit.parsers.paloalto.system import logical_routers
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    EXT_FAMILY,
    EXT_IF_TYPE,
    EXT_IMPLICIT,
    EXT_MGMT_PROFILE,
    EXT_MODE,
    EXT_PARENT,
    EXT_UNIT_TAG,
    EXT_VIRTUAL_ROUTER,
    EXT_ZONE_TYPE,
    INTERFACE_MODES,
    INTERFACE_TYPES,
    MGMT_PROTOCOLS,
    UNIT_ONLY_TYPES,
    YES,
    ZONE_TYPES,
)


@dataclass
class InterfaceDraft:
    """Interface lue, avant affectation à un contexte (vsys).

    Attributes:
        name: nom PAN-OS.
        addresses: adresses ``adresse/préfixe``.
        comment: commentaire.
        extensions: extensions PAN-OS.
        source: élément d'origine.
        profile: profil de gestion d'interface.
    """

    name: str
    addresses: tuple[str, ...]
    comment: str | None
    extensions: dict[str, JsonValue]
    source: Element
    profile: str | None = None


@dataclass
class NetworkModel:
    """Réseau d'un équipement : interfaces et routes, à répartir entre les contextes.

    Attributes:
        interfaces: interfaces lues, par nom.
        routes: routes avec le nom de leur interface de sortie.
        profiles: protocoles autorisés par profil de gestion d'interface.
    """

    interfaces: dict[str, InterfaceDraft] = field(default_factory=dict)
    routes: list[tuple[Route, str | None]] = field(default_factory=list)
    profiles: dict[str, tuple[str, ...]] = field(default_factory=dict)


def parse_zones(state: ParseState, ctx: ContextBuilder, vsys: Element) -> dict[str, str]:
    """Zones d'un vsys ; retourne l'appartenance interface → identifiant de zone."""
    walker = state.walker
    membership: dict[str, str] = {}
    for entry in walker.entries(vsys, "zone", attributes=True):
        network = walker.child(entry, "network")
        zone_type = next(
            (
                t
                for t in ZONE_TYPES
                if network is not None and Walker.single(network, t) is not None
            ),
            None,
        )
        members = walker.members(network, zone_type) if network is not None and zone_type else None
        if members is None:
            zone_type = None  # liste illisible : conservée telle quelle, type non déduit
        extensions: dict[str, JsonValue] = {EXT_ZONE_TYPE: zone_type} if zone_type else {}
        fields = common_fields(state, entry, extensions)
        zone_id = make_id("zone", ctx.context_id, fields["name"])
        interface_ids = []
        for member in members or ():
            membership[member] = zone_id
            interface_ids.append(make_id("interface", ctx.context_id, member))
        ctx.zones.append(Zone(id=zone_id, interface_ids=tuple(interface_ids), **fields))
        ctx.zone_names[fields["name"]] = zone_id
    return membership


def _ip_addresses(state: ParseState, layer: Element) -> tuple[str, ...]:
    """Adresses ``ip/entry`` valides ; un nom d'objet reste un bloc non analysé."""
    values: list[str] = []
    for entry in state.walker.entries(layer, "ip"):
        name = entry.get("name", "")
        try:
            ipaddress.ip_interface(name)
        except ValueError:
            state.walker.release(entry)
            continue
        values.append(name)
    return tuple(values)


def _draft(
    state: ParseState, entry: Element, layer: Element, extensions: dict[str, JsonValue]
) -> InterfaceDraft:
    """Interface lue à partir de son entrée et du nœud portant ses adresses."""
    walker = state.walker
    return InterfaceDraft(
        name=entry.get("name", ""),
        addresses=_ip_addresses(state, layer),
        comment=walker.text(entry, "comment"),
        extensions=extensions,
        source=entry,
        profile=walker.text(layer, "interface-management-profile"),
    )


def _units(
    state: ParseState, model: NetworkModel, layer: Element, if_type: str, parent: str | None
) -> None:
    """Sous-interfaces (``units/entry``) d'une interface ou d'un type logique."""
    walker = state.walker
    for unit in walker.entries(layer, "units"):
        extensions: dict[str, JsonValue] = {EXT_IF_TYPE: if_type}
        if parent is not None:
            extensions[EXT_PARENT] = parent
        tag = walker.text(unit, "tag")
        if tag is not None:
            extensions[EXT_UNIT_TAG] = tag
        draft = _draft(state, unit, unit, extensions)
        model.interfaces[draft.name] = draft


def _physical(state: ParseState, model: NetworkModel, entry: Element, if_type: str) -> None:
    """Interface physique ou agrégée, avec son mode et ses sous-interfaces."""
    walker = state.walker
    mode = next((m for m in INTERFACE_MODES if Walker.single(entry, m) is not None), "")
    node = Walker.single(entry, mode) if mode else None
    extensions: dict[str, JsonValue] = {EXT_IF_TYPE: if_type}
    if node is None:
        draft = InterfaceDraft(
            entry.get("name", ""), (), walker.text(entry, "comment"), extensions, entry
        )
    else:
        layer = walker.visit(node)
        extensions[EXT_MODE] = mode
        draft = _draft(state, entry, layer, extensions)
        _units(state, model, layer, if_type, draft.name)
    model.interfaces[draft.name] = draft


def parse_interfaces(state: ParseState, device: Element, model: NetworkModel) -> None:
    """Interfaces de ``network/interface`` (physiques, agrégées, boucle, tunnel, VLAN)."""
    walker = state.walker
    interfaces = walker.path(device, "network", "interface")
    if interfaces is None:
        return
    for if_type in INTERFACE_TYPES:
        for entry in walker.entries(interfaces, if_type):
            _physical(state, model, entry, if_type)
    for if_type in UNIT_ONLY_TYPES:
        container = walker.child(interfaces, if_type)
        if container is not None:
            _units(state, model, container, if_type, None)


@dataclass(frozen=True, slots=True)
class ManagementProfile:
    """Profil de gestion d'interface.

    Attributes:
        protocols: protocoles autorisés.
        origin: niveau qui définit le profil.
    """

    protocols: tuple[str, ...]
    origin: Origin


def read_management_profiles(state: ParseState, device: Element) -> dict[str, ManagementProfile]:
    """Protocoles autorisés par profil de gestion d'interface.

    Lecture seule : les profils restent des blocs conservés tels quels ; les services
    d'administration du NIR en sont **déduits** (ils ne sont pas réécrits par le renderer).
    """
    profiles: dict[str, ManagementProfile] = {}
    container: Element | None = device
    for tag in ("network", "profiles", "interface-management-profile"):
        container = Walker.single(container, tag) if container is not None else None
    for entry in container.findall("entry") if container is not None else ():
        enabled = tuple(p for p in MGMT_PROTOCOLS if (entry.findtext(p) or "").strip() == YES)
        profiles[entry.get("name", "")] = ManagementProfile(enabled, state.provenance(entry))
    return profiles


def parse_routes(state: ParseState, device: Element, model: NetworkModel, device_id: str) -> None:
    """Routes statiques IPv4 et IPv6 de chaque routeur virtuel.

    Un routeur virtuel dont aucune route n'est lue redevient un bloc non analysé : le renderer
    ne recrée un routeur qu'à partir de ses routes, il disparaîtrait sinon sans être signalé.
    """
    walker = state.walker
    for router in walker.entries(walker.path(device, "network"), "virtual-router"):
        count = len(model.routes)
        table = walker.child(router, "routing-table")
        for family, hop_tag in (("ip", "ip-address"), ("ipv6", "ipv6-address")):
            container = walker.path(table, family) if table is not None else None
            for entry in walker.entries(container, "static-route", attributes=True):
                _route(state, model, entry, (device_id, router.get("name", ""), family, hop_tag))
        if len(model.routes) == count:
            walker.release(router)
    _logical_routes(state, model, device, device_id)


def _route(
    state: ParseState, model: NetworkModel, entry: Element, where: tuple[str, str, str, str]
) -> None:
    """Une route statique ; une destination non CIDR (ex. objet) reste un bloc non analysé."""
    walker = state.walker
    device_id, router, family, hop_tag = where
    try:
        destination = walker.text(entry, "destination") or ""
        ipaddress.ip_network(destination, strict=True)
        nexthop = walker.child(entry, "nexthop")
        gateway = walker.text(nexthop, hop_tag) if nexthop is not None else None
        interface = walker.text(entry, "interface")
        metric = walker.text(entry, "metric")
        fields = common_fields(state, entry, {EXT_VIRTUAL_ROUTER: router, EXT_FAMILY: family})
        route = Route(
            id=make_id("route", device_id, f"{router}\x1f{family}\x1f{fields['name']}"),
            destination=destination,
            gateway=gateway,
            metric=int(metric) if metric else 0,
            **fields,
        )
    except ValueError as error:
        walker.release(entry)
        state.issue(
            Severity.WARNING,
            "route.unparsed",
            f"Route « {entry.get('name')} » conservée sans analyse : {error}",
        )
        return
    model.routes.append((route, interface))


def _logical_routes(
    state: ParseState, model: NetworkModel, device: Element, device_id: str
) -> None:
    """Routes statiques des routeurs logiques, en lecture seule.

    Le détail reste dans la section ``network/logical-router``, réécrite telle quelle.
    """
    known: set[str] = set()
    for router, vrf in logical_routers(device):
        for family, hop_tag in (("ip", "ip-address"), ("ipv6", "ipv6-address")):
            for entry in vrf.findall(f"routing-table/{family}/static-route/entry"):
                count = len(model.routes)
                _route(state, model, entry, (device_id, router, family, hop_tag))
                state.walker.release(entry)
                if len(model.routes) == count:
                    continue
                route, interface = model.routes.pop()
                if route.id in known:
                    state.issue(
                        Severity.WARNING,
                        "route.duplicate",
                        f"Route « {route.name} » en double dans « {router} » : première retenue.",
                    )
                    continue
                known.add(route.id)
                extensions = {**route.vendor_extensions, EXT_IMPLICIT: True}
                implicit = route.model_copy(update={"vendor_extensions": extensions})
                model.routes.append((implicit, interface))


def build_interface(
    draft: InterfaceDraft, state: ParseState, scope: str, zone_id: str | None
) -> Interface:
    """Interface NIR à partir d'une interface lue (``scope`` : contexte d'affectation)."""
    extensions = dict(draft.extensions)
    if draft.profile is not None:
        extensions[EXT_MGMT_PROFILE] = draft.profile
    origin = state.provenance(draft.source)
    mode = extensions.get(EXT_MODE)
    paths = {"comment": "comment", "addresses": f"{mode}/ip" if mode else "ip"}
    return Interface(
        id=make_id("interface", scope, draft.name),
        name=draft.name,
        addresses=draft.addresses,
        comment=draft.comment,
        zone_id=zone_id,
        source_ref=state.source(draft.source),
        origin=origin,
        value_origins=state.value_origins(draft.source, paths, origin),
        vendor_extensions=extensions,
    )


def implicit_interface(name: str, scope: str, zone_id: str | None) -> Interface:
    """Interface citée (zone, route) sans être configurée dans le contexte ``scope``."""
    return Interface(
        id=make_id("interface", scope, name),
        name=name,
        zone_id=zone_id,
        vendor_extensions={EXT_IMPLICIT: True},
    )


def admin_services(
    interfaces: list[Interface], profiles: dict[str, ManagementProfile]
) -> tuple[AdminService, ...]:
    """Services d'administration déduits des profils de gestion des interfaces."""
    result: list[AdminService] = []
    for interface in interfaces:
        name = interface.vendor_extensions.get(EXT_MGMT_PROFILE)
        profile = profiles.get(name) if isinstance(name, str) else None
        if profile is not None and profile.protocols:
            result.append(
                AdminService(
                    interface_id=interface.id, protocols=profile.protocols, origin=profile.origin
                )
            )
    return tuple(result)
