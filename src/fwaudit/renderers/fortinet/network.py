"""Rendu FortiOS du réseau : interfaces, zones, routes statiques (ADR-0016)."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from fwaudit.model.objects import Interface
from fwaudit.model.policy import Context
from fwaudit.model.report import Severity
from fwaudit.renderers.fortinet.state import Names, RenderState
from fwaudit.vendors.fortinet import (
    EXT_FAMILY,
    EXT_IMPLICIT,
    EXT_INTERFACE_ZONE,
    EXT_SETTINGS,
    EXT_UNRESOLVED,
    FAMILY_IPV6,
)
from fwaudit.vendors.fortinet_cli import Node, new_config, new_entry, put, restore

DEFAULT_DISTANCE = 10


def render_interfaces(parent: Node, contexts: Sequence[Context], state: RenderState) -> None:
    """Interfaces de tous les contextes dans ``system interface`` (section globale).

    Les interfaces sont écrites dans l'ordre du fichier d'origine, chacune avec ``set vdom``.
    """
    pairs = [
        (context, interface)
        for context in contexts
        for interface in context.interfaces
        if not interface.vendor_extensions.get(EXT_IMPLICIT)
    ]
    for context, interface in sorted(pairs, key=lambda pair: _line(pair[1])):
        _interface(parent, context, interface, state)


def _line(interface: Interface) -> int:
    """Ligne d'origine d'une interface (0 si elle ne vient pas d'un fichier FortiOS)."""
    source = interface.source_ref
    return source.line_start or 0 if source is not None else 0


def _interface(parent: Node, context: Context, interface: Interface, state: RenderState) -> None:
    services = {
        service.interface_id: service.protocols
        for service in (context.admin_access.services if context.admin_access else ())
    }
    node = new_entry(new_config(parent, "system interface"), interface.name)
    put(node, "vdom", [context.name], quoted=True)
    ipv4 = [a for a in interface.addresses if ipaddress.ip_interface(a).version == 4]  # noqa: PLR2004
    if ipv4:
        parsed = ipaddress.ip_interface(ipv4[0])
        put(node, "ip", [str(parsed.ip), str(parsed.netmask)])
    if len(ipv4) > 1 or len(ipv4) != len(interface.addresses):
        state.issue(
            Severity.LOSS,
            "interface.addresses",
            f"Interface « {interface.name} » : seule la première adresse IPv4 est écrite.",
            interface.id,
        )
    put(node, "allowaccess", list(services.get(interface.id, ())))
    if not interface.enabled:
        put(node, "status", ["down"])
    put(node, "description", [interface.comment] if interface.comment else [], quoted=True)
    restore(node, interface.vendor_extensions.get(EXT_SETTINGS))


def render_zones(parent: Node, context: Context, names: Names) -> None:
    """Section ``system zone`` (zones déclarées, hors zones implicites d'interface)."""
    for zone in context.zones:
        ext = zone.vendor_extensions
        if ext.get(EXT_INTERFACE_ZONE) or ext.get(EXT_UNRESOLVED):
            continue
        node = new_entry(new_config(parent, "system zone"), zone.name)
        put(node, "interface", [names.name(i) for i in zone.interface_ids], quoted=True)
        put(node, "description", [zone.comment] if zone.comment else [], quoted=True)
        restore(node, ext.get(EXT_SETTINGS))


def render_routes(parent: Node, context: Context, names: Names) -> None:
    """Sections ``router static`` et ``router static6``."""
    counters = {False: 0, True: 0}
    for route in context.routes:
        network = ipaddress.ip_network(route.destination)
        ipv6 = route.vendor_extensions.get(EXT_FAMILY) == FAMILY_IPV6 or network.version == 6  # noqa: PLR2004
        counters[ipv6] += 1
        number = route.name if route.name.isdigit() else str(counters[ipv6])
        node = new_entry(new_config(parent, f"router static{'6' if ipv6 else ''}"), number)
        if ipv6:
            put(node, "dst", [str(network)])
        else:
            put(node, "dst", [str(network.network_address), str(network.netmask)])
        put(node, "gateway", [route.gateway] if route.gateway else [])
        put(node, "device", [names.name(route.interface_id)] if route.interface_id else [], True)
        if route.metric != DEFAULT_DISTANCE:
            put(node, "distance", [str(route.metric)])
        put(node, "comment", [route.comment] if route.comment else [], quoted=True)
        restore(node, route.vendor_extensions.get(EXT_SETTINGS))
