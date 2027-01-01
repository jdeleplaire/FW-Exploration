"""Usage et doublons des objets d'adresses et de services d'un contexte."""

from __future__ import annotations

import re
from collections.abc import Hashable, Iterable, Iterator, Mapping
from dataclasses import dataclass

from fwaudit.audit import vendor_hints
from fwaudit.model.base import ConfiguredElement, NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import AddressGroup, AddressObject, RefList, ServiceGroup, ServiceObject
from fwaudit.model.policy import Context, Device, NatRule, UnparsedBlock

ANY = "any"
#: Textes d'un bloc conservé tel quel : contenu des balises.
_TEXT = re.compile(r">([^<>]+)<")


def objects_of(context: Context) -> tuple[NirElement, ...]:
    """Objets et groupes d'adresses et de services du contexte."""
    return (
        *context.addresses,
        *context.address_groups,
        *context.services,
        *context.service_groups,
    )


def referenced_ids(context: Context) -> set[str]:
    """Identifiants d'adresses et de services utilisés, directement ou via un groupe utilisé."""
    direct: set[str] = set()
    for rulebase in context.rulebases:
        for rule in rulebase.rules:
            direct.update(_refs(rule.sources, rule.destinations, rule.services))
    for nat_rulebase in context.nat_rulebases:
        for nat in nat_rulebase.rules:
            direct.update(_nat_refs(nat))
    for application in context.applications:
        direct.update(application.service_ids)
    members: dict[str, tuple[str, ...]] = {g.id: g.member_ids for g in context.address_groups}
    members.update({g.id: g.member_ids for g in context.service_groups})
    pending, seen = list(direct), set(direct)
    while pending:
        for member in members.get(pending.pop(), ()):
            if member not in seen:
                seen.add(member)
                pending.append(member)
    return seen


def _refs(*lists: RefList) -> Iterator[str]:
    for refs in lists:
        if refs != ANY:
            yield from refs


def _nat_refs(nat: NatRule) -> Iterator[str]:
    yield from _refs(nat.original_sources, nat.original_destinations, nat.original_services)
    for target in (
        nat.translated_source_id,
        nat.translated_destination_id,
        nat.translated_service_id,
    ):
        if target is not None:
            yield target


def quoted_names(device: Device) -> frozenset[str]:
    """Textes des parties conservées mais non interprétées : un nom d'objet peut y être cité."""
    found: set[str] = set()
    for element in iter_elements(device):
        if isinstance(element, ConfiguredElement):
            for setting in element.settings:
                found.update(setting.values)
        elif isinstance(element, UnparsedBlock):
            found.update(text.strip() for text in _TEXT.findall(element.text))
    for context in device.contexts:
        found.update(gateway.peer for gateway in context.ike_gateways if gateway.peer)
    return frozenset(found)


@dataclass(frozen=True, slots=True)
class DeviceUsage:
    """Usages à l'échelle d'un équipement.

    Attributes:
        shared_names: noms des objets utilisés dans au moins un contexte.
        quoted: textes des parties non interprétées.
    """

    shared_names: frozenset[str]
    quoted: frozenset[str]

    @classmethod
    def of(cls, device: Device) -> DeviceUsage:
        """Calcule les usages d'un équipement."""
        names: set[str] = set()
        for context in device.contexts:
            used = referenced_ids(context)
            names.update(e.name for e in objects_of(context) if e.id in used)
        return cls(frozenset(names), quoted_names(device))


def is_referenced(
    element: NirElement, used: set[str], usage: DeviceUsage, *, dynamic: bool
) -> bool | None:
    """Objet utilisé ? Indéterminé s'il peut l'être par une partie non interprétée.

    Args:
        element: objet ou groupe.
        used: identifiants utilisés dans le contexte.
        usage: usages de l'équipement.
        dynamic: le contexte a des groupes dynamiques, qui choisissent leurs membres par étiquette.
    """
    shared = vendor_hints.origin(element.vendor_extensions) == "shared"
    if element.id in used or (shared and element.name in usage.shared_names):
        return True
    if element.name in usage.quoted or (dynamic and element.tags):
        return None
    return False


def _content(element: NirElement) -> Hashable | None:
    """Contenu comparable d'un objet ; ``None`` s'il est vide ou inconnu."""
    if isinstance(element, AddressObject):
        value = element.to_set()
        return ("address", value.v4, value.v6, value.opaque, value.is_any)
    if isinstance(element, ServiceObject):
        ports = [
            tuple(sorted((p.start, p.end) for p in ranges))
            for ranges in (element.source_ports, element.destination_ports)
        ]
        return ("service", element.protocol, *ports, element.icmp_type, element.icmp_code)
    if isinstance(element, AddressGroup | ServiceGroup) and element.member_ids:
        return ("group", frozenset(element.member_ids))
    return None


def _details(element: NirElement) -> dict[str, object]:
    """Attributs propres au constructeur, qui peuvent distinguer deux objets de même contenu."""
    return vendor_hints.distinguishing(element.vendor_extensions)


@dataclass(frozen=True, slots=True)
class Duplicate:
    """Objet de même contenu qu'un autre.

    Attributes:
        of: nom de l'objet à conserver.
        certain: faux si des attributs propres au constructeur diffèrent.
    """

    of: str
    certain: bool


def duplicates(elements: Iterable[NirElement]) -> Mapping[str, Duplicate]:
    """Objets en double, par identifiant ; le premier de chaque série est celui à conserver.

    Un objet partagé est conservé de préférence. Un objet remplacé par un autre de même nom à un
    niveau plus précis n'est pas un doublon.
    """
    first: dict[Hashable, NirElement] = {}
    found: dict[str, Duplicate] = {}
    live = [e for e in elements if e.overridden_by is None]
    live.sort(key=lambda e: vendor_hints.origin(e.vendor_extensions) == "user")
    for element in live:
        if vendor_hints.origin(element.vendor_extensions) not in vendor_hints.OWNED:
            continue
        content = _content(element)
        if content is None:
            continue
        kept = first.setdefault(content, element)
        if kept is not element:
            found[element.id] = Duplicate(kept.name, _details(kept) == _details(element))
    return found
