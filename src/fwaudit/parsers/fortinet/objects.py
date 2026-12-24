"""Objets FortiOS vers le NIR : adresses, groupes, services, plages horaires (ADR-0016).

Les noms sont d'abord enregistrés (identifiants déterministes), puis les objets sont construits :
un groupe peut ainsi citer un membre défini plus loin. Une entrée d'un type non pris en charge
(adresse géographique, dynamique…) n'est pas lue : elle reste un bloc conservé tel quel, et ses
références deviennent des ensembles opaques signalés.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import JsonValue

from fwaudit.model.base import make_id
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
from fwaudit.model.services import PROTO_ICMP, PROTO_ICMPV6
from fwaudit.parsers.fortinet.builder import ContextBuilder, with_extras
from fwaudit.vendors.fortinet import (
    ENABLE,
    EXT_ANY_MEMBERS,
    EXT_COMPOSITE,
    EXT_FAMILY,
    EXT_IMPLICIT,
    EXT_PART,
    EXT_PREDEFINED,
    EXT_SCHEDULE,
    FAMILY_IPV6,
    PORT_PROTOCOLS,
    PREDEFINED_ADDRESSES,
    PREDEFINED_SCHEDULES,
    PREDEFINED_SERVICES,
    invert_mask,
)
from fwaudit.vendors.fortinet_cli import Node

#: Format des dates d'une plage ponctuelle FortiOS (``08:00 2026/01/01``).
ONETIME_FORMAT = "%H:%M %Y/%m/%d"
#: Protocoles d'un service personnalisé lus par le parseur.
_PORT_PROTOCOL = "TCP/UDP/SCTP"
#: Nombre de mots de « set wildcard <adresse> <masque> ».
WILDCARD_WORDS = 2
_ICMP_PROTOCOLS = {"ICMP": PROTO_ICMP, "ICMP6": PROTO_ICMPV6}


def find(containers: list[Node], name: str) -> list[Node]:
    """Blocs ``config name`` des conteneurs d'un VDOM (marqués comme lus)."""
    return [node for container in containers for node in container.configs(name)]


def entries(containers: list[Node], name: str) -> list[Node]:
    """Entrées de tous les blocs ``config name`` des conteneurs, sans doublon de nom.

    Une entrée déjà vue dans un bloc précédent (section répétée) reste non lue : elle est
    conservée comme bloc non analysé et signalée, comme un doublon dans un même bloc.
    """
    found: list[Node] = []
    seen: set[str] = set()
    for node in find(containers, name):
        for entry in node.entries():
            if entry.name in seen:
                entry.consumed = False
                continue
            seen.add(entry.name)
            found.append(entry)
    return found


def release(node: Node) -> None:
    """Rend une entrée « non lue » : elle sera conservée comme bloc non analysé."""
    node.consumed = False
    node.used.clear()


def predefined(name: str, names: frozenset[str]) -> dict[str, JsonValue]:
    """Extension « objet par défaut » si ``name`` en fait partie."""
    return {EXT_PREDEFINED: True} if name in names else {}


# --- Adresses -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class AddressValue:
    """Valeur d'adresse convertie pour le NIR."""

    kind: AddressKind
    value: str
    value_end: str | None = None


def _mask_network(texts: list[str], default: str) -> str:
    """Réseau ``adresse/préfixe`` à partir de ``adresse masque`` ou ``adresse/préfixe``."""
    if not texts:
        return default
    if len(texts) == 1:
        return str(ipaddress.ip_network(texts[0], strict=False))
    return str(ipaddress.ip_network(f"{texts[0]}/{texts[1]}", strict=False))


def _host_or_network(network: str) -> AddressValue:
    parsed = ipaddress.ip_network(network)
    if parsed.num_addresses == 1 and parsed.prefixlen == parsed.max_prefixlen:
        return AddressValue(AddressKind.HOST, str(parsed.network_address))
    return AddressValue(AddressKind.NETWORK, str(parsed))


def address_value(node: Node, ipv6: bool) -> AddressValue | None:
    """Valeur d'une entrée ``firewall address`` ou ``address6``, ou ``None`` si non prise en charge.

    Raises:
        ValueError: valeur invalide.
    """
    kind = node.value("type", "ipprefix" if ipv6 else "ipmask")
    if kind in {"ipmask", "ipprefix"}:
        key, default = ("ip6", "::/0") if ipv6 else ("subnet", "0.0.0.0/0")
        return _host_or_network(_mask_network(node.values(key), default))
    if kind == "iprange":
        start, end = node.value("start-ip"), node.value("end-ip")
        if start is None or end is None:
            return None
        return AddressValue(AddressKind.RANGE, start, end)
    if kind in {"fqdn", "wildcard-fqdn"}:
        value = node.value(kind)
        return AddressValue(AddressKind.FQDN, value) if value else None
    if kind == "wildcard" and not ipv6:
        return _wildcard(node.values("wildcard"))
    return None


def _wildcard(texts: list[str]) -> AddressValue | None:
    """Adresse générique FortiOS (``set wildcard <adresse> <masque>``), masque inversé."""
    if len(texts) != WILDCARD_WORDS:
        return None
    return AddressValue(AddressKind.WILDCARD, texts[0], invert_mask(texts[1]))


class ObjectReader:
    """Lecture des objets d'un VDOM.

    Args:
        ctx: contexte en construction.
        containers: blocs du VDOM (racine du fichier, ou entrées ``config vdom``).
    """

    def __init__(self, ctx: ContextBuilder, containers: list[Node]) -> None:
        """Prépare la lecture d'un VDOM (``containers`` : blocs où chercher les sections)."""
        self.ctx = ctx
        self.containers = containers

    def register(self) -> None:
        """Enregistre les noms de toutes les tables d'adresses (identifiants seulement)."""
        ctx = self.ctx
        tables: tuple[tuple[str, str, str, dict[str, str]], ...] = (
            ("firewall address", "address", "", ctx.addresses_v4),
            ("firewall addrgrp", "address_group", "", ctx.addresses_v4),
            ("firewall vip", "address", "vip", ctx.addresses_v4),
            ("firewall vipgrp", "address_group", "vip", ctx.addresses_v4),
            ("firewall address6", "address", "ipv6", ctx.addresses_v6),
            ("firewall addrgrp6", "address_group", "ipv6", ctx.addresses_v6),
            ("firewall ippool", "address", "ippool", ctx.pool_names),
        )
        for section, kind, suffix, table in tables:
            for container in self.containers:
                for node in container.children:
                    if node.kind == "config" and node.name == section:
                        for entry in node.children:
                            if entry.kind == "edit":
                                table.setdefault(
                                    entry.name, make_id(kind, ctx.scoped(suffix), entry.name)
                                )

    def read_addresses(self) -> None:
        """Adresses IPv4 et IPv6, puis groupes (dont les membres sont déjà enregistrés)."""
        for ipv6, section in ((False, "firewall address"), (True, "firewall address6")):
            for node in entries(self.containers, section):
                self._address(node, ipv6)
        for ipv6, section in ((False, "firewall addrgrp"), (True, "firewall addrgrp6")):
            for node in entries(self.containers, section):
                self._address_group(node, ipv6)

    def _address(self, node: Node, ipv6: bool) -> None:
        ctx = self.ctx
        try:
            value = address_value(node, ipv6)
        except ValueError:
            value = None
        if value is None:
            release(node)
            self._forget(node.name, ipv6)
            return
        extensions = predefined(node.name, PREDEFINED_ADDRESSES)
        if ipv6:
            extensions[EXT_FAMILY] = FAMILY_IPV6
        try:
            address = AddressObject(
                id=make_id("address", ctx.scoped("ipv6" if ipv6 else ""), node.name),
                name=node.name,
                kind=value.kind,
                value=value.value,
                value_end=value.value_end,
                comment=node.value("comment"),
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node, extensions),
            )
        except ValueError:
            release(node)
            self._forget(node.name, ipv6)
            return
        ctx.addresses.append(address)

    def _forget(self, name: str, ipv6: bool) -> None:
        """Retire un nom non construit : ses références deviendront des ensembles opaques."""
        table = self.ctx.addresses_v6 if ipv6 else self.ctx.addresses_v4
        table.pop(name, None)
        self.ctx.state.issue(
            Severity.WARNING,
            "address.unsupported",
            f"Adresse « {name} » d'un type non pris en charge ou invalide : conservée telle "
            "quelle, non analysée.",
        )

    def _address_group(self, node: Node, ipv6: bool) -> None:
        ctx = self.ctx
        group_id = make_id("address_group", ctx.scoped("ipv6" if ipv6 else ""), node.name)
        members = tuple(dict.fromkeys(ctx.address_ref(m, ipv6) for m in node.values("member")))
        exclude = node.settings.get("exclude")  # lu sans marquer : réécrit tel quel
        if exclude is not None and exclude.texts == [ENABLE]:
            ctx.state.issue(
                Severity.LOSS,
                "address_group.exclude",
                f"Groupe « {node.name} » : l'exclusion de membres n'est pas modélisée ; le groupe "
                "est analysé sans exclusion (plus large que l'original).",
                group_id,
            )
        extensions = predefined(node.name, PREDEFINED_ADDRESSES)
        if ipv6:
            extensions[EXT_FAMILY] = FAMILY_IPV6
        ctx.address_groups.append(
            AddressGroup(
                id=group_id,
                name=node.name,
                member_ids=members,
                comment=node.value("comment"),
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node, extensions),
            )
        )


# --- Services -----------------------------------------------------------------------------------


def parse_port_item(item: str) -> tuple[PortRange, PortRange | None]:
    """Élément ``dst[-dsthaut][:src[-srchaut]]`` d'une plage de ports FortiOS.

    Raises:
        ValueError: élément mal formé ou hors domaine.
    """
    destination, _, source = item.partition(":")
    return _port_range(destination), _port_range(source) if source else None


def _port_range(text: str) -> PortRange:
    low, _, high = text.partition("-")
    return PortRange(start=int(low), end=int(high or low))


@dataclass(frozen=True)
class ServicePart:
    """Partie d'un service personnalisé : un protocole et une même plage de ports source."""

    protocol: int
    source: PortRange | None = None
    destinations: tuple[PortRange, ...] = ()
    icmp_type: int | None = None
    icmp_code: int | None = None


def port_parts(node: Node) -> list[ServicePart]:
    """Parties d'un service ``TCP/UDP/SCTP`` (une par protocole et plage source).

    Raises:
        ValueError: plage de ports invalide.
    """
    grouped: dict[tuple[int, PortRange | None], list[PortRange]] = {}
    for name, number in PORT_PROTOCOLS.items():
        for item in node.values(f"{name}-portrange"):
            destination, source = parse_port_item(item)
            grouped.setdefault((number, source), []).append(destination)
    return [
        ServicePart(protocol, source, tuple(destinations))
        for (protocol, source), destinations in grouped.items()
    ]


class ServiceReader:
    """Lecture des services et groupes de services d'un VDOM."""

    def __init__(self, ctx: ContextBuilder, containers: list[Node]) -> None:
        """Prépare la lecture d'un VDOM (``containers`` : blocs où chercher les sections)."""
        self.ctx = ctx
        self.containers = containers

    def read(self) -> None:
        """Services personnalisés, puis groupes."""
        customs = entries(self.containers, "firewall service custom")
        groups = entries(self.containers, "firewall service group")
        ctx = self.ctx
        for node in customs:
            ctx.service_names.setdefault(node.name, make_id("service", ctx.context_id, node.name))
        for node in groups:
            ctx.service_names.setdefault(
                node.name, make_id("service_group", ctx.context_id, node.name)
            )
        for node in customs:
            self._custom(node)
        for node in groups:
            self._group(node)

    def _custom(self, node: Node) -> None:
        protocol = node.value("protocol", _PORT_PROTOCOL) or ""
        try:
            parts = self._parts(node, protocol)
            if parts:
                self._build(node, parts)
        except ValueError:
            parts = None
        if parts is None:
            release(node)
            self.ctx.service_names.pop(node.name, None)
            self.ctx.state.issue(
                Severity.WARNING,
                "service.unsupported",
                f"Service « {node.name} » d'un type non pris en charge ou invalide : conservé tel "
                "quel, non analysé.",
            )
        elif not parts:  # tout protocole IP : « any » dans une politique
            self.ctx.all_services.add(node.name)
            self.ctx.service_names.pop(node.name, None)
            self.ctx.any_services[node.name] = node.extras()

    def _parts(self, node: Node, protocol: str) -> list[ServicePart] | None:
        """Parties du service, liste vide pour « tout protocole », ``None`` si non pris en charge.

        Raises:
            ValueError: valeur invalide.
        """
        if protocol == _PORT_PROTOCOL:
            return port_parts(node) or None
        if protocol in _ICMP_PROTOCOLS:
            icmp_type, code = node.value("icmptype"), node.value("icmpcode")
            return [
                ServicePart(
                    _ICMP_PROTOCOLS[protocol],
                    icmp_type=int(icmp_type) if icmp_type else None,
                    icmp_code=int(code) if code else None,
                )
            ]
        if protocol == "IP":
            number = int(node.value("protocol-number", "0") or "0")
            return [] if number == 0 else [ServicePart(number)]
        return None

    def _build(self, node: Node, parts: list[ServicePart]) -> None:
        ctx = self.ctx
        extensions = predefined(node.name, PREDEFINED_SERVICES)
        comment = node.value("comment")
        objects = [self._object(node, part, index, len(parts)) for index, part in enumerate(parts)]
        if len(objects) == 1:
            ctx.services.append(
                objects[0].model_copy(
                    update={
                        "comment": comment,
                        "source_ref": ctx.state.source(node),
                        "vendor_extensions": with_extras(node, extensions),
                    }
                )
            )
            return
        ctx.services.extend(objects)
        group_id = make_id("service_group", ctx.context_id, node.name)
        ctx.service_names[node.name] = group_id
        ctx.service_groups.append(
            ServiceGroup(
                id=group_id,
                name=node.name,
                member_ids=tuple(obj.id for obj in objects),
                comment=comment,
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node, {**extensions, EXT_COMPOSITE: True}),
            )
        )

    def _object(self, node: Node, part: ServicePart, index: int, total: int) -> ServiceObject:
        """Objet service d'une partie (identifiant propre si le service est composite)."""
        ctx = self.ctx
        if total == 1:
            element_id = make_id("service", ctx.context_id, node.name)
            extensions: dict[str, JsonValue] = {}
        else:
            element_id = make_id("service", ctx.scoped("part"), f"{node.name}\x1f{index}")
            extensions = {EXT_PART: True, EXT_IMPLICIT: True}
        return ServiceObject(
            id=element_id,
            name=node.name,
            protocol=part.protocol,
            destination_ports=part.destinations,
            source_ports=(part.source,) if part.source is not None else (),
            icmp_type=part.icmp_type,
            icmp_code=part.icmp_code,
            vendor_extensions=extensions,
        )

    def _group(self, node: Node) -> None:
        ctx = self.ctx
        members: list[str] = []
        any_members: list[JsonValue] = []
        for member in node.values("member"):
            if ctx.is_any_service(member):
                any_members.append(member)
                ctx.state.issue(
                    Severity.BLOCKING,
                    "service_group.any",
                    f"Groupe « {node.name} » : le membre « {member} » (tout protocole) n'est pas "
                    "représentable dans un groupe ; le groupe est incomplet.",
                )
                continue
            members.append(ctx.service_ref(member))
        extensions = predefined(node.name, PREDEFINED_SERVICES)
        if any_members:
            extensions[EXT_ANY_MEMBERS] = any_members
        ctx.service_groups.append(
            ServiceGroup(
                id=make_id("service_group", ctx.context_id, node.name),
                name=node.name,
                member_ids=tuple(dict.fromkeys(members)),
                comment=node.value("comment"),
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node, extensions),
            )
        )


# --- Plages horaires ----------------------------------------------------------------------------


def _onetime(text: str | None) -> datetime | None:
    """Date d'une plage ponctuelle (heure locale de l'équipement, lue comme UTC : ADR-0016)."""
    if text is None:
        return None
    return datetime.strptime(text, ONETIME_FORMAT).replace(tzinfo=UTC)


def read_schedules(ctx: ContextBuilder, containers: list[Node]) -> None:
    """Plages récurrentes et ponctuelles ; les groupes de plages restent conservés tels quels."""
    readers: tuple[tuple[str, Callable[[Node], Schedule]], ...] = (
        ("firewall schedule recurring", lambda node: _recurring(ctx, node)),
        ("firewall schedule onetime", lambda node: _onetime_schedule(ctx, node)),
    )
    for section, reader in readers:
        for node in entries(containers, section):
            try:
                schedule = reader(node)
            except ValueError:
                release(node)
                continue
            ctx.schedules.append(schedule)
            ctx.schedule_names[node.name] = schedule.id


def _recurring(ctx: ContextBuilder, node: Node) -> Schedule:
    days = node.values("day")
    start, end = node.value("start", "00:00"), node.value("end", "00:00")
    definition: dict[str, JsonValue] = {"type": "recurring", "day": list(days)}
    definition.update({"start": start, "end": end})
    return Schedule(
        id=make_id("schedule", ctx.context_id, node.name),
        name=node.name,
        recurrence=f"jours={','.join(days) or 'aucun'} ; de {start} à {end}",
        source_ref=ctx.state.source(node),
        vendor_extensions=with_extras(
            node, {EXT_SCHEDULE: definition, **predefined(node.name, PREDEFINED_SCHEDULES)}
        ),
    )


def _onetime_schedule(ctx: ContextBuilder, node: Node) -> Schedule:
    start_text, end_text = node.text("start"), node.text("end")
    definition: dict[str, JsonValue] = {"type": "onetime", "start": start_text, "end": end_text}
    return Schedule(
        id=make_id("schedule", ctx.context_id, node.name),
        name=node.name,
        start=_onetime(start_text),
        end=_onetime(end_text),
        source_ref=ctx.state.source(node),
        vendor_extensions=with_extras(
            node, {EXT_SCHEDULE: definition, **predefined(node.name, PREDEFINED_SCHEDULES)}
        ),
    )
