"""Objets d'un export FMC vers le NIR (ADR-0018).

Les objets d'un FMC sont communs à tous les pare-feu : seuls ceux que cite la politique d'un
équipement entrent dans son contexte. Un objet absent de l'export, ou dont la valeur n'est pas
lisible, devient un groupe opaque : jamais « any », jamais oublié.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    RefList,
    Schedule,
    SecurityProfileRef,
    ServiceGroup,
    ServiceObject,
    UserGroup,
)
from fwaudit.parsers.cisco.builder import ContextBuilder, Range
from fwaudit.parsers.cisco.fmc_bag import Bag, Json, table, tables, text
from fwaudit.vendors.cisco import EXT_FMC_ID, EXT_IMPLICIT, EXT_UNRESOLVED, MAX_PORT, PROTOCOLS

ANY: Final = "any"
MAX_DEPTH: Final = 50
_ANY_NETWORKS: Final = {
    ANY: (AddressKind.ANY, None),
    "any-ipv4": (AddressKind.NETWORK, "0.0.0.0/0"),
    "any-ipv6": (AddressKind.NETWORK, "::/0"),
}
_PROTOCOL_ALIASES: Final = {"icmpv6": "icmp6", "ipv6-icmp": "icmp6", "icmpv4": "icmp"}
_WHOLE: Final = frozenset({"", "any", "all"})


class Opaque(ValueError):  # noqa: N818 - signal interne, jamais montré comme une erreur
    """Un service n'a pas de valeur connue."""


def address_value(raw: str) -> tuple[AddressKind, str, str | None]:
    """Nature et valeur d'une adresse : hôte, réseau ou plage.

    Raises:
        ValueError: adresse invalide.
    """
    if "-" in raw:
        first, last = (str(ipaddress.ip_address(part.strip())) for part in raw.split("-", 1))
        return AddressKind.RANGE, first, last
    if "/" in raw:
        return AddressKind.NETWORK, str(ipaddress.ip_network(raw, strict=False)), None
    return AddressKind.HOST, str(ipaddress.ip_address(raw)), None


def port_range(raw: object) -> list[Range]:
    """Plage de ports « 443 » ou « 8000-8010 » (vide : tous les ports).

    Raises:
        ValueError: port invalide.
    """
    value = str(raw).strip().lower() if raw is not None else ""
    if value in _WHOLE:
        return []
    first, _, last = value.partition("-")
    found = (int(first), int(last or first))
    if not 0 <= found[0] <= found[1] <= MAX_PORT:
        msg = f"plage de ports invalide : {value}"
        raise ValueError(msg)
    return [found]


def protocol_of(raw: object) -> int:
    """Numéro d'un protocole écrit en chiffres ou par son nom.

    Raises:
        ValueError: protocole inconnu.
    """
    word = str(raw).strip().lower()
    word = _PROTOCOL_ALIASES.get(word, word)
    return PROTOCOLS[word] if word in PROTOCOLS else int(word)


def _optional_number(raw: object) -> int | None:
    value = str(raw).strip().lower() if raw is not None else ""
    return None if value in _WHOLE else int(value)


class FmcObjects:
    """Conversion, à la demande, des objets cités par la politique d'un équipement."""

    def __init__(self, ctx: ContextBuilder, bag: Bag) -> None:
        """Prépare la conversion vers le contexte ``ctx``."""
        self.ctx = ctx
        self.bag = bag
        self._active: list[str] = []
        self.used: set[str] = set()

    # --- Adresses ------------------------------------------------------------------------------

    def networks(self, column: object) -> RefList:
        """Colonne d'adresses ``{objects: […], literals: […]}`` ; absente : « any »."""
        refs = [self.address(item) for item in tables(table(column).get("objects"))]
        refs.extend(self.literal(item) for item in tables(table(column).get("literals")))
        return tuple(dict.fromkeys(refs)) or ANY

    def literal(self, item: Json) -> str:
        """Adresse écrite en clair dans une règle ou un groupe."""
        raw = text(item.get("value"))
        try:
            kind, value, end = address_value(raw)
        except ValueError:
            return self.ctx.unresolved(raw[:200] or "valeur vide", "adresse en clair illisible")
        return self.ctx.literal(kind, value, end, raw)

    def address(self, reference: Json) -> str:
        """Identifiant NIR de l'objet ou du groupe d'adresses cité."""
        item = self.bag.get(reference)
        uid = text(item.get("id"))
        name = text(item.get("name")) or uid or "sans nom"
        self.used.add(uid)
        if "objects" in item or "literals" in item:
            return self._address_group(item, uid, name)
        raw = text(item.get("value"))
        if not raw and name in _ANY_NETWORKS:
            kind, network = _ANY_NETWORKS[name]
            return self._address_object(uid or name, name, (kind, network, None), item)
        if not raw:
            return self.ctx.unresolved(name, "objet absent de l'export, ou sans valeur")
        try:
            value = (
                (AddressKind.FQDN, raw, None)
                if text(item.get("type")) == "FQDN"
                else address_value(raw)
            )
            return self._address_object(uid, name, value, item)
        except ValueError:
            return self.ctx.unresolved(name, "valeur d'adresse illisible")

    def _address_object(
        self, uid: str, name: str, value: tuple[AddressKind, str | None, str | None], item: Json
    ) -> str:
        element_id = self.ctx.make("address", uid)
        self.ctx.addresses[element_id] = AddressObject(
            id=element_id,
            name=name,
            kind=value[0],
            value=value[1],
            value_end=value[2],
            comment=text(item.get("description")) or None,
            source_ref=self.ctx.state.source(),
            vendor_extensions={EXT_FMC_ID: uid},
        )
        return element_id

    def _address_group(self, item: Json, uid: str, name: str) -> str:
        element_id = self.ctx.make("address_group", uid)
        if element_id in self.ctx.address_groups:
            return element_id
        if uid in self._active or len(self._active) > MAX_DEPTH:
            return self.ctx.unresolved(name, "groupes imbriqués en boucle")
        self._active.append(uid)
        members = self.networks(item)
        self._active.pop()
        if members == ANY:
            return self.ctx.unresolved(name, "groupe sans membre dans l'export")
        self.ctx.address_groups[element_id] = AddressGroup(
            id=element_id,
            name=name,
            member_ids=tuple(members),
            comment=text(item.get("description")) or None,
            source_ref=self.ctx.state.source(),
            vendor_extensions={EXT_FMC_ID: uid},
        )
        return element_id

    # --- Services ------------------------------------------------------------------------------

    def services(self, sources: object, destinations: object, notes: list[str]) -> RefList:
        """Services d'une règle, d'après ses ports source et destination.

        Un service sans valeur connue ajoute une remarque à ``notes`` : la règle est alors
        approchée, et l'audit ne conclut rien de ses services.
        """
        wanted = self._ports(destinations, notes)
        origins = self._ports(sources, notes)
        if origins == ANY:
            return wanted
        self.ctx.cited.update(origins, () if wanted == ANY else wanted)
        source_leaves = [leaf for ref in origins for leaf in self._leaves(ref)]
        if wanted == ANY:
            return self._combine(source_leaves, None)
        targets = [leaf for ref in wanted for leaf in self._leaves(ref)]
        combined = self._combine(source_leaves, targets)
        if {leaf.protocol for leaf in targets} - {leaf.protocol for leaf in source_leaves}:
            notes.append("ports source et destination de protocoles différents")
        return combined or wanted

    def _ports(self, column: object, notes: list[str]) -> RefList:
        found: list[str] = []
        entries: list[tuple[Callable[[Json], str], Json]] = [
            *((self.service, item) for item in tables(table(column).get("objects"))),
            *((self._port_literal, item) for item in tables(table(column).get("literals"))),
        ]
        for read, item in entries:
            try:
                found.append(read(item))
            except Opaque as unknown:
                notes.append(f"service « {unknown} » absent de l'export ou illisible")
                found.append(self._opaque_service(str(unknown)))
        whole = any(ref == ANY for ref in found)
        return ANY if whole else tuple(dict.fromkeys(found)) or ANY

    def _opaque_service(self, name: str) -> str:
        element_id = self.ctx.make("service_group", "unresolved", name)
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id,
            name=name,
            source_ref=self.ctx.state.source(),
            vendor_extensions={EXT_UNRESOLVED: True},
        )
        return element_id

    def _leaves(self, element_id: str) -> list[ServiceObject]:
        if element_id in self.ctx.services:
            return [self.ctx.services[element_id]]
        members = self.ctx.service_groups[element_id].member_ids
        return [leaf for member in members for leaf in self._leaves(member)]

    def _combine(
        self, sources: Sequence[ServiceObject], destinations: Sequence[ServiceObject] | None
    ) -> tuple[str, ...]:
        """Ports source (définis comme des ports d'objet) croisés avec les ports destination."""
        found = []
        for source in sources:
            ports = [(p.start, p.end) for p in source.destination_ports]
            if destinations is None:
                found.append(self.ctx.service(source.protocol, ports))
            for target in destinations or ():
                if target.protocol == source.protocol:
                    wanted = [(p.start, p.end) for p in target.destination_ports]
                    found.append(self.ctx.service(source.protocol, ports, wanted))
        return tuple(dict.fromkeys(found))

    def _port_literal(self, item: Json) -> str:
        """Port ou type ICMP écrit en clair ; « any » pour tous les protocoles."""
        try:
            return self._port_value(item)
        except ValueError:
            raise Opaque(json.dumps(item, ensure_ascii=False)[:120]) from None

    def _port_value(self, item: Json) -> str:
        """Service décrit par un littéral ou un objet.

        Raises:
            ValueError: protocole, port ou type ICMP illisible.
        """
        kind = text(item.get("type")).lower()
        if kind.startswith("icmpv"):
            protocol = PROTOCOLS["icmp6" if kind.startswith("icmpv6") else "icmp"]
            icmp = (_optional_number(item.get("icmpType")), _optional_number(item.get("code")))
            return self.ctx.service(protocol, icmp=icmp)
        raw = item.get("protocol")
        if str(raw).strip().lower() in {"any", "all"} or kind == "anyprotocolportobject":
            return ANY
        return self.ctx.service(protocol_of(raw), (), port_range(item.get("port")))

    def service(self, reference: Json) -> str:
        """Identifiant NIR de l'objet ou du groupe de ports cité.

        Raises:
            Opaque: objet absent de l'export ou illisible.
        """
        item = self.bag.get(reference)
        uid = text(item.get("id"))
        name = text(item.get("name")) or uid or "sans nom"
        self.used.add(uid)
        if "objects" in item:
            return self._service_group(item, uid, name)
        try:
            model_id = self._port_value(item)
        except ValueError:
            raise Opaque(name) from None
        if model_id == ANY:
            return ANY
        element_id = self.ctx.make("service", uid)
        self.ctx.services[element_id] = self.ctx.services[model_id].model_copy(
            update={
                "id": element_id,
                "name": name,
                "comment": text(item.get("description")) or None,
                "vendor_extensions": {EXT_FMC_ID: uid},
            }
        )
        return element_id

    def _service_group(self, item: Json, uid: str, name: str) -> str:
        element_id = self.ctx.make("service_group", uid)
        if element_id in self.ctx.service_groups:
            return element_id
        members = tables(item.get("objects"))
        if uid in self._active or len(self._active) > MAX_DEPTH or not members:
            raise Opaque(name)
        self._active.append(uid)
        try:
            refs = [self.service(member) for member in members]
        finally:
            self._active.pop()
        if ANY in refs:
            return ANY
        self.ctx.service_groups[element_id] = ServiceGroup(
            id=element_id,
            name=name,
            member_ids=tuple(dict.fromkeys(refs)),
            comment=text(item.get("description")) or None,
            source_ref=self.ctx.state.source(),
            vendor_extensions={EXT_FMC_ID: uid},
        )
        return element_id

    # --- Autres critères -----------------------------------------------------------------------

    def zones(self, column: object) -> RefList:
        """Zones de sécurité d'une règle."""
        return self.zone_list(tables(table(column).get("objects")))

    def zone_list(self, items: list[Json]) -> RefList:
        """Zones ou groupes d'interfaces cités."""
        names = [text(self.bag.get(i).get("name")) or text(i.get("id")) for i in items]
        return tuple(dict.fromkeys(self.ctx.zone(name) for name in names if name)) or ANY

    def applications(self, column: object, notes: list[str]) -> RefList:
        """Applications d'une règle ; les filtres (risque, catégorie) ne sont pas modélisés."""
        value = table(column)
        found = []
        for item in tables(value.get("applications")):
            name = text(item.get("name")) or text(item.get("id")) or "sans nom"
            element_id = self.ctx.make("application", name)
            self.ctx.applications[element_id] = Application(
                id=element_id,
                name=name,
                vendor_app_id=text(item.get("id")) or name,
                vendor_extensions={EXT_IMPLICIT: True},
            )
            found.append(element_id)
        if value.get("applicationFilters") or value.get("inlineApplicationFilters"):
            notes.append("filtre d'applications")
        return tuple(dict.fromkeys(found)) or ANY

    def users(self, column: object) -> RefList:
        """Utilisateurs et groupes d'une règle."""
        found = []
        for item in tables(table(column).get("objects")):
            name = text(item.get("name")) or text(item.get("id")) or "sans nom"
            element_id = self.ctx.make("user_group", name)
            self.ctx.user_groups[element_id] = UserGroup(
                id=element_id,
                name=name,
                identity_source=text(table(item.get("realm")).get("name")) or None,
                vendor_extensions={EXT_IMPLICIT: True},
            )
            found.append(element_id)
        return tuple(dict.fromkeys(found)) or ANY

    def profile(self, kind: str, reference: Json) -> str:
        """Profil d'inspection appliqué par une règle."""
        name = text(reference.get("name")) or text(reference.get("id")) or kind
        element_id = self.ctx.make("profile", kind, name)
        self.ctx.profiles[element_id] = SecurityProfileRef(
            id=element_id, name=name, profile_type=kind
        )
        return element_id

    def schedule(self, reference: Json) -> str:
        """Plage horaire ; sans date lisible, la définition d'origine est gardée en texte."""
        item = self.bag.get(reference)
        name = text(item.get("name")) or text(item.get("id")) or "sans nom"
        self.used.add(text(item.get("id")))
        element_id = self.ctx.make("schedule", text(item.get("id")), name)
        recurrence: JsonValue = item.get("recurrenceList")
        start, end = (_date(item.get(f"effective{side}DateTime")) for side in ("Start", "End"))
        detail = json.dumps(recurrence, ensure_ascii=False, sort_keys=True) if recurrence else None
        if detail is None and start is None and end is None:
            detail = "définition absente de l'export"
        self.ctx.schedules[element_id] = Schedule(
            id=element_id,
            name=name,
            start=start,
            end=end,
            recurrence=detail,
            vendor_extensions={EXT_FMC_ID: text(item.get("id"))},
        )
        return element_id


def _date(raw: object) -> datetime | None:
    """Date ISO, lue en UTC ; « Start Now » et « Never End » n'en sont pas."""
    try:
        return datetime.fromisoformat(text(raw)).replace(tzinfo=UTC)
    except ValueError:
        return None
