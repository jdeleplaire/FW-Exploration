"""Rendu PAN-OS du réseau : interfaces, zones, routes statiques."""

from __future__ import annotations

from collections.abc import Iterable

from fwaudit.core import xml
from fwaudit.core.xml import Element
from fwaudit.model.objects import Interface, Zone
from fwaudit.model.policy import Route
from fwaudit.renderers.paloalto.tree import Names, child, entry, members, path, text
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
    UNIT_ONLY_TYPES,
)


def _ext(interface: Interface, key: str) -> str | None:
    value = interface.vendor_extensions.get(key)
    return str(value) if value is not None else None


def _addressing(layer: Element, interface: Interface) -> None:
    """Adresses IP et profil de gestion d'une interface."""
    if interface.addresses:
        ip = xml.sub_element(layer, "ip")
        for address in interface.addresses:
            xml.sub_element(ip, "entry", name=address)
    text(layer, "interface-management-profile", _ext(interface, EXT_MGMT_PROFILE))


def _physical(container: Element, interface: Interface) -> Element:
    """Entrée d'une interface physique ; retourne le nœud de mode (ou l'entrée)."""
    node = entry(
        child(container, _ext(interface, EXT_IF_TYPE) or "ethernet"), interface, description=False
    )
    mode = _ext(interface, EXT_MODE)
    if mode is None and _ext(interface, EXT_IF_TYPE) is None:
        mode = "layer3"
    layer = xml.sub_element(node, mode) if mode is not None else node
    if mode is not None:
        _addressing(layer, interface)
    text(node, "comment", interface.comment)
    return layer


def _unit(container: Element, layers: dict[str, Element], interface: Interface) -> None:
    """Sous-interface, sous le mode de son interface parente ou sous un type logique."""
    parent = _ext(interface, EXT_PARENT)
    if parent is not None and parent in layers:
        units = child(layers[parent], "units")
    else:
        units = path(container, _ext(interface, EXT_IF_TYPE) or "loopback", "units")
    node = entry(units, interface, description=False)
    text(node, "tag", _ext(interface, EXT_UNIT_TAG))
    _addressing(node, interface)
    text(node, "comment", interface.comment)


def render_interfaces(device: Element, interfaces: Iterable[Interface]) -> None:
    """Écrit ``network/interface`` : interfaces physiques puis sous-interfaces."""
    selected = [i for i in interfaces if not i.vendor_extensions.get(EXT_IMPLICIT)]
    if not selected:
        return
    container = path(device, "network", "interface")
    layers: dict[str, Element] = {}
    units: list[Interface] = []
    for interface in selected:
        if (
            _ext(interface, EXT_PARENT) is not None
            or _ext(interface, EXT_IF_TYPE) in UNIT_ONLY_TYPES
        ):
            units.append(interface)
        else:
            layers[interface.name] = _physical(container, interface)
    for interface in units:
        _unit(container, layers, interface)


def render_zone(vsys: Element, zone: Zone, names: Names) -> None:
    """Écrit une zone et ses interfaces membres."""
    node = entry(child(vsys, "zone"), zone)
    zone_type = zone.vendor_extensions.get(EXT_ZONE_TYPE)
    if zone_type is None and zone.interface_ids:
        zone_type = "layer3"
    if zone_type is not None:
        members(child(node, "network"), str(zone_type), [names.of(i) for i in zone.interface_ids])


def render_route(device: Element, route: Route, names: Names) -> None:
    """Écrit une route statique dans son routeur virtuel."""
    router = str(route.vendor_extensions.get(EXT_VIRTUAL_ROUTER, "default"))
    family = str(route.vendor_extensions.get(EXT_FAMILY, "ip"))
    vr = child(path(device, "network", "virtual-router"), "entry", router)
    node = entry(path(vr, "routing-table", family, "static-route"), route)
    text(node, "destination", route.destination)
    if route.gateway is not None:
        hop = "ipv6-address" if family == "ipv6" else "ip-address"
        text(xml.sub_element(node, "nexthop"), hop, route.gateway)
    if route.interface_id is not None:
        text(node, "interface", names.of(route.interface_id))
    if route.metric:
        text(node, "metric", str(route.metric))
