"""Rendu FortiOS des objets : adresses, groupes, services, plages horaires, pools (ADR-0016)."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping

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
from fwaudit.model.services import PROTO_ICMP, PROTO_ICMPV6
from fwaudit.renderers.fortinet.state import Names, RenderState, is_ipv6_value
from fwaudit.vendors.fortinet import (
    ALL_SERVICE,
    EXT_ANY_MEMBERS,
    EXT_ANY_SERVICES,
    EXT_COMPOSITE,
    EXT_FAMILY,
    EXT_IMPLICIT,
    EXT_IPPOOL,
    EXT_PART,
    EXT_SCHEDULE,
    EXT_SETTINGS,
    EXT_UNRESOLVED,
    EXT_VIP,
    EXT_VIP_GROUP,
    FAMILY_IPV6,
    PROTOCOL_NAMES,
    invert_mask,
)
from fwaudit.vendors.fortinet_cli import Node, new_config, new_entry, put, restore

#: Extensions d'objets écrits ailleurs, ou jamais écrits (créés à partir d'une référence).
_SKIPPED = (EXT_IMPLICIT, EXT_UNRESOLVED, EXT_VIP, EXT_IPPOOL, EXT_PART, EXT_VIP_GROUP)
_ONETIME_FORMAT = "%H:%M %Y/%m/%d"


def unsupported(element: NirElement) -> str | None:
    """Raison pour laquelle un objet d'un autre constructeur ne peut pas être écrit."""
    if isinstance(element, AddressGroup) and element.dynamic_filter is not None:
        return "groupe dynamique ou défini hors de la configuration"
    return None


def skipped(extensions: Mapping[str, object]) -> bool:
    """Vrai si l'élément n'est pas écrit dans sa section ordinaire."""
    return any(extensions.get(key) for key in _SKIPPED)


def _mask(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> list[str]:
    return [str(network.network_address), str(network.netmask)]


def _address_settings(node: Node, address: AddressObject, ipv6: bool) -> None:
    """Réglages de valeur d'une adresse, selon sa nature."""
    value, end = address.value or "", address.value_end or ""
    if address.kind in {AddressKind.HOST, AddressKind.NETWORK, AddressKind.ANY}:
        network = ipaddress.ip_network(value or ("::/0" if ipv6 else "0.0.0.0/0"), strict=False)
        if ipv6:
            put(node, "ip6", [str(network)])
        else:
            put(node, "subnet", _mask(network))
    elif address.kind == AddressKind.RANGE:
        put(node, "type", ["iprange"])
        put(node, "start-ip", [value])
        put(node, "end-ip", [end])
    elif address.kind == AddressKind.FQDN:
        kind = "wildcard-fqdn" if "*" in value else "fqdn"
        put(node, "type", [kind])
        put(node, kind, [value], quoted=True)
    else:
        put(node, "type", ["wildcard"])
        put(node, "wildcard", [value, invert_mask(end)])


def render_addresses(parent: Node, context: Context, names: Names, state: RenderState) -> None:
    """Sections ``firewall address``, ``address6``, ``addrgrp``, ``addrgrp6``."""
    for address in context.addresses:
        if skipped(address.vendor_extensions):
            continue
        ipv6 = address.vendor_extensions.get(EXT_FAMILY) == FAMILY_IPV6 or is_ipv6_value(
            address.value
        )
        node = new_entry(new_config(parent, f"firewall address{'6' if ipv6 else ''}"), address.name)
        _address_settings(node, address, ipv6)
        put(node, "comment", [address.comment] if address.comment else [], quoted=True)
        restore(node, address.vendor_extensions.get(EXT_SETTINGS))
    for group in context.address_groups:
        _address_group(parent, group, names, state)


def _address_group(parent: Node, group: AddressGroup, names: Names, state: RenderState) -> None:
    extensions = group.vendor_extensions
    if skipped(extensions):
        return
    if group.dynamic_filter is not None:
        state.issue(
            Severity.LOSS,
            "address_group.dynamic",
            f"Groupe dynamique « {group.name} » sans équivalent FortiOS : non écrit.",
            group.id,
        )
        return
    ipv6 = extensions.get(EXT_FAMILY) == FAMILY_IPV6 or any(
        names.is_ipv6(member) for member in group.member_ids
    )
    node = new_entry(new_config(parent, f"firewall addrgrp{'6' if ipv6 else ''}"), group.name)
    any_members = group.vendor_extensions.get(EXT_ANY_MEMBERS)
    extra = [str(m) for m in any_members] if isinstance(any_members, list) else []
    put(node, "member", [names.name(m) for m in group.member_ids] + extra, quoted=True)
    put(node, "comment", [group.comment] if group.comment else [], quoted=True)
    restore(node, extensions.get(EXT_SETTINGS))


def render_vip_groups(parent: Node, context: Context, names: Names) -> None:
    """Section ``firewall vipgrp``."""
    for group in context.address_groups:
        if group.vendor_extensions.get(EXT_VIP_GROUP):
            node = new_entry(new_config(parent, "firewall vipgrp"), group.name)
            put(node, "member", [names.name(m) for m in group.member_ids], quoted=True)
            put(node, "comments", [group.comment] if group.comment else [], quoted=True)
            restore(node, group.vendor_extensions.get(EXT_SETTINGS))


def render_pools(parent: Node, context: Context) -> None:
    """Section ``firewall ippool``."""
    for pool in context.addresses:
        if pool.vendor_extensions.get(EXT_IPPOOL):
            node = new_entry(new_config(parent, "firewall ippool"), pool.name)
            put(node, "startip", [pool.value or ""])
            put(node, "endip", [pool.value_end or pool.value or ""])
            put(node, "comments", [pool.comment] if pool.comment else [], quoted=True)
            restore(node, pool.vendor_extensions.get(EXT_SETTINGS))


# --- Services -----------------------------------------------------------------------------------


def _range(ports: PortRange) -> str:
    return str(ports.start) if ports.start == ports.end else f"{ports.start}-{ports.end}"


def _port_items(service: ServiceObject) -> list[str]:
    destinations = [_range(r) for r in service.destination_ports] or ["1-65535"]
    sources = [_range(r) for r in service.source_ports]
    if not sources:
        return destinations
    return [f"{d}:{s}" for d in destinations for s in sources]


def _service_settings(node: Node, parts: list[ServiceObject]) -> None:
    """Réglages de protocole d'un service personnalisé (une ou plusieurs parties)."""
    first = parts[0]
    if first.protocol in (PROTO_ICMP, PROTO_ICMPV6):
        put(node, "protocol", ["ICMP" if first.protocol == PROTO_ICMP else "ICMP6"])
        put(node, "icmptype", [str(first.icmp_type)] if first.icmp_type is not None else [])
        put(node, "icmpcode", [str(first.icmp_code)] if first.icmp_code is not None else [])
        return
    if first.protocol not in PROTOCOL_NAMES or not (first.destination_ports or first.source_ports):
        put(node, "protocol", ["IP"])
        put(node, "protocol-number", [str(first.protocol)])
        return
    items: dict[str, list[str]] = {}
    for part in parts:
        items.setdefault(PROTOCOL_NAMES[part.protocol], []).extend(_port_items(part))
    for protocol, values in items.items():
        put(node, f"{protocol}-portrange", values)


def render_services(parent: Node, context: Context, names: Names, state: RenderState) -> None:
    """Sections ``firewall service custom`` et ``firewall service group``."""
    customs = new_config(parent, "firewall service custom")
    any_services = context.vendor_extensions.get(EXT_ANY_SERVICES)
    for name, extras in any_services.items() if isinstance(any_services, dict) else []:
        node = new_entry(customs, name)
        put(node, "protocol", ["IP"])
        restore(node, extras)
    if not isinstance(any_services, dict):
        put(new_entry(customs, ALL_SERVICE), "protocol", ["IP"])
    customs_first: list[ServiceObject | ServiceGroup] = [
        s for s in context.services if not skipped(s.vendor_extensions)
    ]
    customs_first += [g for g in context.service_groups if g.vendor_extensions.get(EXT_COMPOSITE)]
    for element in sorted(customs_first, key=_line):  # ordre du fichier d'origine
        if isinstance(element, ServiceObject):
            _custom(customs, element.name, [element], element)
        else:
            _service_group(parent, customs, element, names, state)
    for group in context.service_groups:
        if not group.vendor_extensions.get(EXT_COMPOSITE):
            _service_group(parent, customs, group, names, state)


def _line(element: ServiceObject | ServiceGroup) -> int:
    """Ligne d'origine d'un élément (0 s'il ne vient pas d'un fichier FortiOS)."""
    source = element.source_ref
    return source.line_start or 0 if source is not None else 0


def _custom(
    customs: Node, name: str, parts: list[ServiceObject], owner: ServiceObject | ServiceGroup
) -> None:
    node = new_entry(customs, name)
    _service_settings(node, parts)
    put(node, "comment", [owner.comment] if owner.comment else [], quoted=True)
    restore(node, owner.vendor_extensions.get(EXT_SETTINGS))


def _service_group(
    parent: Node, customs: Node, group: ServiceGroup, names: Names, state: RenderState
) -> None:
    if group.vendor_extensions.get(EXT_UNRESOLVED):
        return
    if group.vendor_extensions.get(EXT_COMPOSITE):
        parts = [names.elements[m] for m in group.member_ids if m in names.elements]
        services = [p for p in parts if isinstance(p, ServiceObject)]
        if services:
            _custom(customs, group.name, services, group)
            return
        state.issue(Severity.LOSS, "service.composite", f"Service « {group.name} » vide.", group.id)
        return
    node = new_entry(new_config(parent, "firewall service group"), group.name)
    any_members = group.vendor_extensions.get(EXT_ANY_MEMBERS)
    extra = [str(m) for m in any_members] if isinstance(any_members, list) else []
    put(node, "member", [names.name(m) for m in group.member_ids] + extra, quoted=True)
    put(node, "comment", [group.comment] if group.comment else [], quoted=True)
    restore(node, group.vendor_extensions.get(EXT_SETTINGS))


# --- Plages horaires ----------------------------------------------------------------------------


def render_schedules(parent: Node, context: Context, state: RenderState) -> None:
    """Sections ``firewall schedule recurring`` et ``onetime``."""
    for schedule in context.schedules:
        if skipped(schedule.vendor_extensions):
            continue
        definition = schedule.vendor_extensions.get(EXT_SCHEDULE)
        if isinstance(definition, dict) and definition.get("type") == "recurring":
            _recurring(parent, schedule, definition)
        elif schedule.start is not None or schedule.end is not None or _onetime(definition):
            node = new_entry(new_config(parent, "firewall schedule onetime"), schedule.name)
            for key, value in (("start", schedule.start), ("end", schedule.end)):
                if value is not None:
                    put(node, key, [value.strftime(_ONETIME_FORMAT)], quoted=True)
            restore(node, schedule.vendor_extensions.get(EXT_SETTINGS))
        else:
            state.issue(
                Severity.LOSS,
                "schedule",
                f"Plage horaire « {schedule.name} » sans équivalent FortiOS : non écrite.",
                schedule.id,
            )


def _onetime(definition: object) -> bool:
    """Vrai pour une plage ponctuelle FortiOS (même sans dates)."""
    return isinstance(definition, dict) and definition.get("type") == "onetime"


def _recurring(parent: Node, schedule: Schedule, definition: Mapping[str, object]) -> None:
    node = new_entry(new_config(parent, "firewall schedule recurring"), schedule.name)
    days = definition.get("day")
    put(node, "day", [str(day) for day in days] if isinstance(days, list) else [])
    for key in ("start", "end"):
        value = definition.get(key)
        if value not in (None, "00:00"):
            put(node, key, [str(value)], quoted=True)
    restore(node, schedule.vendor_extensions.get(EXT_SETTINGS))
