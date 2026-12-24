"""Réseau FortiOS vers le NIR : interfaces, zones, routes statiques (ADR-0016).

Une politique FortiOS cite indifféremment une zone (``system zone``) ou une interface qui
n'appartient à aucune zone. Le NIR ne connaît que des zones : chaque interface hors zone reçoit
donc une **zone implicite** de même nom (extension ``fortinet.interface_zone``), que le renderer
n'écrit pas.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from fwaudit.model.base import make_id
from fwaudit.model.objects import Interface, Zone
from fwaudit.model.policy import AdminService, Route
from fwaudit.model.report import Severity
from fwaudit.parsers.fortinet.builder import ContextBuilder, ParseState, with_extras
from fwaudit.parsers.fortinet.objects import entries
from fwaudit.vendors.fortinet import (
    EXT_FAMILY,
    EXT_IMPLICIT,
    EXT_INTERFACE_ZONE,
    FAMILY_IPV6,
    ROOT_VDOM,
)
from fwaudit.vendors.fortinet_cli import Node

#: Adresse « non configurée » d'une interface ou d'une passerelle.
UNSET_ADDRESSES = frozenset({"0.0.0.0", "::"})  # noqa: S104  # nosec B104 - comparaison, aucune écoute


@dataclass
class NetworkModel:
    """Réseau lu, par contexte.

    Attributes:
        admin_services: services d'administration ouverts, par identifiant de contexte.
    """

    admin_services: dict[str, list[AdminService]] = field(default_factory=dict)


def interface_address(texts: list[str]) -> str | None:
    """Adresse ``ip/préfixe`` d'un réglage ``set ip adresse masque`` (``None`` si non configurée).

    Raises:
        ValueError: valeur invalide.
    """
    if not texts or texts[0] in UNSET_ADDRESSES:
        return None
    raw = texts[0] if len(texts) == 1 else f"{texts[0]}/{texts[1]}"
    return str(ipaddress.ip_interface(raw))


def read_zones(ctx: ContextBuilder, containers: list[Node]) -> dict[str, str]:
    """Zones du VDOM ; retourne l'appartenance interface → identifiant de zone."""
    membership: dict[str, str] = {}
    for node in entries(containers, "system zone"):
        zone_id = make_id("zone", ctx.context_id, node.name)
        members = node.values("interface")
        for member in members:
            membership.setdefault(member, zone_id)
        ctx.zone_names[node.name] = zone_id
        ctx.zones.append(
            Zone(
                id=zone_id,
                name=node.name,
                interface_ids=tuple(
                    dict.fromkeys(make_id("interface", ctx.context_id, m) for m in members)
                ),
                comment=node.value("description"),
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node),
            )
        )
    return membership


def read_interfaces(
    state: ParseState,
    global_containers: list[Node],
    contexts: dict[str, ContextBuilder],
    memberships: dict[str, dict[str, str]],
) -> NetworkModel:
    """Interfaces (section globale), réparties entre les VDOM d'après ``set vdom``."""
    model = NetworkModel()
    fallback = next(iter(contexts.values()))
    for node in entries(global_containers, "system interface"):
        vdom = node.value("vdom", ROOT_VDOM) or ROOT_VDOM
        ctx = contexts.get(vdom, fallback)
        if vdom not in contexts:
            state.issue(
                Severity.WARNING,
                "interface.vdom",
                f"Interface « {node.name} » rattachée au VDOM inconnu « {vdom} » : placée dans "
                f"« {fallback.name} ».",
            )
        _interface(ctx, node, memberships.get(ctx.name, {}), model)
    for ctx in contexts.values():
        add_member_interfaces(ctx, memberships.get(ctx.name, {}))
        add_interface_zones(ctx)
    return model


def _interface(
    ctx: ContextBuilder, node: Node, membership: dict[str, str], model: NetworkModel
) -> None:
    interface_id = make_id("interface", ctx.context_id, node.name)
    try:
        address = interface_address(node.values("ip"))
    except ValueError:
        address = None
        node.used.discard("ip")  # valeur conservée telle quelle dans les réglages
    access = tuple(node.values("allowaccess"))
    if access:
        services = model.admin_services.setdefault(ctx.context_id, [])
        services.append(AdminService(interface_id=interface_id, protocols=access))
    ctx.interface_names[node.name] = interface_id
    ctx.interfaces.append(
        Interface(
            id=interface_id,
            name=node.name,
            addresses=(address,) if address else (),
            enabled=node.value("status") != "down",
            zone_id=membership.get(node.name),
            comment=node.value("description"),
            source_ref=ctx.state.source(node),
            vendor_extensions=with_extras(node),
        )
    )


def ensure_interface(ctx: ContextBuilder, name: str, zone_id: str | None = None) -> str:
    """Identifiant de l'interface ``name``, créée (implicite) si elle n'existe pas."""
    if name not in ctx.interface_names:
        interface_id = make_id("interface", ctx.context_id, name)
        ctx.interface_names[name] = interface_id
        ctx.interfaces.append(
            Interface(
                id=interface_id, name=name, zone_id=zone_id, vendor_extensions={EXT_IMPLICIT: True}
            )
        )
    return ctx.interface_names[name]


def add_member_interfaces(ctx: ContextBuilder, membership: dict[str, str]) -> None:
    """Interfaces citées par une zone mais absentes de la section globale (implicites)."""
    for name, zone_id in membership.items():
        ensure_interface(ctx, name, zone_id)


def add_interface_zones(ctx: ContextBuilder) -> None:
    """Zone implicite pour chaque interface hors zone (désignable dans une politique)."""
    updated: list[Interface] = []
    for interface in ctx.interfaces:
        if interface.zone_id is not None or interface.name in ctx.zone_names:
            updated.append(interface)
            continue
        zone_id = make_id("zone", ctx.context_id, interface.name)
        ctx.zone_names[interface.name] = zone_id
        ctx.zones.append(
            Zone(
                id=zone_id,
                name=interface.name,
                interface_ids=(interface.id,),
                vendor_extensions={EXT_INTERFACE_ZONE: True},
            )
        )
        updated.append(interface.model_copy(update={"zone_id": zone_id}))
    ctx.interfaces[:] = updated


def read_routes(ctx: ContextBuilder, containers: list[Node]) -> None:
    """Routes statiques IPv4 (``router static``) et IPv6 (``router static6``)."""
    for ipv6, section in ((False, "router static"), (True, "router static6")):
        for node in entries(containers, section):
            _route(ctx, node, ipv6)


def _route(ctx: ContextBuilder, node: Node, ipv6: bool) -> None:
    default = "::/0" if ipv6 else "0.0.0.0/0"
    texts = node.values("dst")
    try:
        destination = str(
            ipaddress.ip_network("/".join(texts[:2]) if texts else default, strict=True)
        )
        gateway = node.value("gateway")
        if gateway is not None:
            ipaddress.ip_address(gateway)
        metric = int(node.value("distance", "10") or "10")
    except ValueError:
        node.consumed = False
        node.used.clear()
        return
    device = node.value("device")
    extensions = with_extras(node, {EXT_FAMILY: FAMILY_IPV6} if ipv6 else {})
    ctx.routes.append(
        Route(
            id=make_id("route", ctx.scoped("ipv6" if ipv6 else ""), node.name),
            name=node.name,
            destination=destination,
            gateway=None if gateway in UNSET_ADDRESSES else gateway,
            interface_id=ensure_interface(ctx, device) if device else None,
            metric=metric,
            comment=node.value("comment"),
            source_ref=ctx.state.source(node),
            vendor_extensions=extensions,
        )
    )
