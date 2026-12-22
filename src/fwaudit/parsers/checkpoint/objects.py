"""Conversion des objets Check Point en éléments du NIR (ADR-0017).

Un objet dont la valeur n'est pas interprétable (type inconnu, adresse invalide, objet mis à jour
par Check Point…) devient un groupe **opaque** : il n'est comparé qu'à lui-même, l'audit ne conclut
donc jamais à tort. Ses attributs sont toujours conservés pour l'export.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final

from pydantic import JsonValue

from fwaudit.model.addresses import AddressSet
from fwaudit.model.base import SourceRef
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    PortRange,
    Schedule,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
)
from fwaudit.model.report import Severity
from fwaudit.model.services import MAX_PORT
from fwaudit.parsers.checkpoint.bag import domain_of, kind_of
from fwaudit.parsers.checkpoint.builder import ContextBuilder, Ref
from fwaudit.vendors.checkpoint import (
    ADDRESS_TYPES,
    ANY,
    APPLICATION_TYPES,
    EXCLUSION_TYPE,
    EXT_EXTRA_MEMBERS,
    EXT_IMPLICIT,
    EXT_OPAQUE,
    EXT_PREDEFINED,
    EXT_SETTINGS,
    EXT_TYPE,
    EXT_UID,
    EXT_UNRESOLVED,
    GROUP_TYPE,
    HOST_TYPES,
    ICMP_SERVICES,
    OTHER_SERVICE,
    PORT_SERVICES,
    PREDEFINED_DOMAIN,
    RANGE_TYPES,
    ROLE_TYPE,
    SERVICE_GROUP_TYPE,
    SERVICE_PREFIX,
    TIME_TYPES,
    ZONE_TYPE,
    Json,
)

MAX_GROUP_DEPTH: Final = 64
MAX_INTERVALS: Final = 256
_PORT_RE: Final = re.compile(r"^\s*([<>]?)\s*(\d{1,5})\s*(?:-\s*(\d{1,5})\s*)?$")
IDENTITY: Final = frozenset({"uid", "name", "type", "comments"})
# Attributs relus par type : ils sont réécrits depuis le NIR et non conservés à part.
_MODELED: Final = {
    "host": frozenset({"ipv4-address", "ipv6-address"}),
    "network": frozenset({"subnet4", "mask-length4", "subnet-mask", "subnet6", "mask-length6"}),
    "range": frozenset(
        {"ipv4-address-first", "ipv4-address-last", "ipv6-address-first", "ipv6-address-last"}
    ),
    "wildcard": frozenset({"ipv4-address", "ipv4-mask-wildcard"}),
    "dns-domain": frozenset({"is-sub-domain"}),
    "group": frozenset({"members"}),
    "port": frozenset({"port", "source-port"}),
    "icmp": frozenset({"icmp-type", "icmp-code"}),
    "other": frozenset({"ip-protocol"}),
}


def is_any(item: Json | None, ref: object) -> bool:
    """Vrai si une référence désigne « Any »."""
    if item is not None:
        return kind_of(item) == "CpmiAnyObject" or (item["name"] == ANY and kind_of(item) == "")
    return ref == ANY or (isinstance(ref, dict) and ref.get("name") == ANY)


@dataclass
class ObjectConverter:
    """Conversion, à la demande et une seule fois, des objets d'un contexte."""

    ctx: ContextBuilder
    _active: list[str] = field(default_factory=list)

    # --- Références ----------------------------------------------------------------------------

    def ref(self, raw: object, expected: str) -> Ref:
        """Élément désigné par ``raw`` ; un objet absent devient un ensemble opaque.

        Args:
            raw: identifiant, nom ou objet en ligne.
            expected: nature supposée si l'objet est absent (``address`` ou ``service``).
        """
        item = self.ctx.state.bag.resolve(raw, self.ctx.domain)
        if item is None:
            return self._unresolved(raw, expected)
        uid = str(item["uid"])
        if uid not in self.ctx.refs:
            self.ctx.refs[uid] = self._convert(item)
            self.ctx.state.converted.add(uid)
        return self.ctx.refs[uid]

    def address(self, raw: object) -> str:
        """Identifiant d'adresse désigné ; tout autre type d'objet devient un groupe opaque.

        Une zone ou un rôle d'accès placé à côté d'adresses s'ajoute à elles (« ou ») : le NIR,
        qui combine zones et adresses par « et », ne peut pas l'exprimer autrement.
        """
        found = self.ref(raw, "address")
        if found.kind == "address":
            return found.element_id
        item = self.ctx.state.bag.resolve(raw, self.ctx.domain)
        if item is None:  # nom inconnu déjà lu comme service : ensemble opaque distinct
            return self._opaque_address({"uid": _label(raw), "name": _label(raw)}, unresolved=True)
        return self._opaque_address(item)

    def service(self, raw: object) -> str:
        """Identifiant de service désigné ; tout autre type devient un service opaque."""
        found = self.ref(raw, "service")
        if found.kind == "service":
            return found.element_id
        item = self.ctx.state.bag.resolve(raw, self.ctx.domain)
        if item is None:
            return self._opaque_service({"uid": _label(raw), "name": _label(raw)}, unresolved=True)
        return self._opaque_service(item)

    def _unresolved(self, raw: object, expected: str) -> Ref:
        label = _label(raw)
        self.ctx.state.issue(
            Severity.WARNING if expected == "address" else Severity.BLOCKING,
            f"{expected}.unresolved",
            f"« {label} » est cité mais absent de l'export : traité comme un ensemble opaque.",
        )
        item = {"uid": label, "name": label}
        if expected == "address":
            return Ref("address", self._opaque_address(item, unresolved=True))
        return Ref("service", self._opaque_service(item, unresolved=True))

    def _opaque_address(self, item: Json, *, unresolved: bool = False) -> str:
        extensions = _extensions(item, frozenset())
        extensions[EXT_UNRESOLVED if unresolved else EXT_OPAQUE] = True
        return self.ctx.add_address_group(
            AddressGroup(
                id=self.ctx.make("address_group", "opaque", str(item["uid"])),
                name=item["name"],
                dynamic_filter=f"{kind_of(item) or 'unresolved'}:{item['name']}",
                source_ref=self._source(),
                vendor_extensions=extensions,
                comment=_comment(item),
            )
        )

    def _opaque_service(self, item: Json, *, unresolved: bool = False) -> str:
        extensions = _extensions(item, frozenset())
        extensions[EXT_UNRESOLVED if unresolved else EXT_OPAQUE] = True
        return self.ctx.add_service_group(
            ServiceGroup(
                id=self.ctx.make("service_group", "opaque", str(item["uid"])),
                name=item["name"],
                source_ref=self._source(),
                vendor_extensions=extensions,
                comment=_comment(item),
            ),
            opaque=True,
        )

    def _source(self) -> SourceRef:
        return self.ctx.state.source()

    # --- Conversion par type -------------------------------------------------------------------

    def _convert(self, item: Json) -> Ref:
        kind = kind_of(item)
        handlers: tuple[tuple[bool, Callable[[Json], Ref]], ...] = (
            (kind in ADDRESS_TYPES, self._address),
            (kind == ZONE_TYPE, self._zone),
            (kind == ROLE_TYPE, self._role),
            (kind in APPLICATION_TYPES, self._application),
            (kind in TIME_TYPES, self._time),
            (kind.startswith(SERVICE_PREFIX), self._service),
        )
        for matches, handler in handlers:
            if matches:
                return handler(item)
        self.ctx.state.issue(
            Severity.WARNING,
            "object.type",
            f"Objet « {item['name']} » de type « {kind} » inconnu : traité comme opaque.",
        )
        return Ref("address", self._opaque_address(item))

    def _address(self, item: Json) -> Ref:
        kind = kind_of(item)
        try:
            if kind == GROUP_TYPE:
                return Ref("address", self._group(item))
            if kind == EXCLUSION_TYPE:
                return Ref("address", self._exclusion(item))
            return Ref("address", self._simple(item))
        except ValueError:
            if kind in ADDRESS_TYPES - HOST_TYPES - {"dynamic-object", "updatable-object"}:
                self.ctx.state.issue(
                    Severity.WARNING,
                    "address.opaque",
                    f"Objet « {item['name']} » ({kind}) : valeur non interprétable, conservée "
                    "telle quelle et traitée comme opaque.",
                )
            return Ref("address", self._opaque_address(item))

    def _simple(self, item: Json) -> str:
        """Hôte, réseau, plage, masque générique ou domaine ; une valeur par famille d'adresses."""
        family, values = _address_values(item)
        if not values:
            msg = "objet sans adresse"
            raise ValueError(msg)
        extensions = _extensions(item, _MODELED[family])
        uid = str(item["uid"])
        if len(values) == 1:
            return self.ctx.add_address(
                AddressObject(
                    id=self.ctx.make("address", uid),
                    name=item["name"],
                    source_ref=self._source(),
                    vendor_extensions=extensions,
                    comment=_comment(item),
                    **values[0],
                )
            )
        parts = [self._part(f"{uid}#{i}", item["name"], v) for i, v in enumerate(values)]
        return self._address_group(item, tuple(parts), extensions)

    def _part(self, key: str, name: str, value: dict[str, Any]) -> str:
        """Valeur implicite, membre d'un objet double pile ou calculé."""
        return self.ctx.add_address(
            AddressObject(
                id=self.ctx.make("address", key),
                name=name,
                vendor_extensions={EXT_IMPLICIT: True},
                **value,
            )
        )

    def _address_group(
        self, item: Json, members: tuple[str, ...], extensions: dict[str, JsonValue]
    ) -> str:
        return self.ctx.add_address_group(
            AddressGroup(
                id=self.ctx.make("address_group", str(item["uid"])),
                name=item["name"],
                member_ids=members,
                source_ref=self._source(),
                vendor_extensions=extensions,
                comment=_comment(item),
            )
        )

    def _group(self, item: Json) -> str:
        members, extra = self._members(item, self.address)
        extensions = _extensions(item, _MODELED["group"])
        if extra:
            extensions[EXT_EXTRA_MEMBERS] = extra
        return self._address_group(item, members, extensions)

    def _members(
        self, item: Json, convert: Callable[[object], str]
    ) -> tuple[tuple[str, ...], list[JsonValue]]:
        """Membres d'un groupe ; ceux qui créent un cycle sont écartés et conservés à part."""
        uid = str(item["uid"])
        raw = item.get("members", [])
        if not isinstance(raw, list):
            msg = "membres illisibles"
            raise ValueError(msg)
        members: dict[str, None] = {}
        extra: list[JsonValue] = []
        self._active.append(uid)
        for ref in raw:
            target = self.ctx.state.bag.resolve(ref, self.ctx.domain)
            if target is not None and (
                target["uid"] in self._active or len(self._active) > MAX_GROUP_DEPTH
            ):
                extra.append(str(target["uid"]))
                self.ctx.state.issue(
                    Severity.WARNING,
                    "group.cycle",
                    f"Groupe « {item['name']} » : membre « {target['name']} » écarté "
                    "(cycle ou imbrication excessive).",
                )
                continue
            members[convert(ref)] = None
        self._active.pop()
        return tuple(members), extra

    def _exclusion(self, item: Json) -> str:
        """Groupe avec exclusion : différence calculée exactement, sinon groupe opaque."""
        uid = str(item["uid"])
        resolve = self.ctx.state.bag.resolve
        sides = [resolve(item.get(key), self.ctx.domain) for key in ("include", "except")]
        if any(side is None or side["uid"] in self._active for side in sides):
            msg = "groupe avec exclusion incomplet"
            raise ValueError(msg)
        self._active.append(uid)
        include, excluded = (self.address(side) for side in sides)
        self._active.pop()
        values = self.ctx.address_values
        if values[include].opaque or values[excluded].opaque:
            msg = "exclusion sur des éléments opaques"
            raise ValueError(msg)
        members = self.interval_parts(values[include].difference(values[excluded]), item["name"])
        return self._address_group(item, members, _extensions(item, frozenset()))

    def interval_parts(self, value: AddressSet, name: str) -> tuple[str, ...]:
        """Objets implicites couvrant exactement les adresses IP de ``value``.

        Raises:
            ValueError: ensemble trop fragmenté.
        """
        bounds = [(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)) for a, b in value.v4]
        bounds6 = [(ipaddress.IPv6Address(a), ipaddress.IPv6Address(b)) for a, b in value.v6]
        if len(bounds) + len(bounds6) > MAX_INTERVALS:
            msg = "ensemble d'adresses trop fragmenté"
            raise ValueError(msg)
        return tuple(
            self._part(
                f"range:{first}-{last}",
                name,
                {"kind": AddressKind.RANGE, "value": str(first), "value_end": str(last)},
            )
            for first, last in (*bounds, *bounds6)
        )

    def _zone(self, item: Json) -> Ref:
        zone = Zone(
            id=self.ctx.make("zone", str(item["uid"])),
            name=item["name"],
            source_ref=self._source(),
            vendor_extensions=_extensions(item, frozenset()),
            comment=_comment(item),
        )
        self.ctx.zones.append(zone)
        return Ref("zone", zone.id)

    def _role(self, item: Json) -> Ref:
        users = item.get("users")
        names = [_label(user) for user in users] if isinstance(users, list) else [str(users or ANY)]
        role = UserGroup(
            id=self.ctx.make("user_group", str(item["uid"])),
            name=item["name"],
            members=tuple(names),
            source_ref=self._source(),
            vendor_extensions=_extensions(item, frozenset()),
            comment=_comment(item),
        )
        self.ctx.user_groups.append(role)
        return Ref("user", role.id)

    def _application(self, item: Json) -> Ref:
        application = Application(
            id=self.ctx.make("application", str(item["uid"])),
            name=item["name"],
            vendor_app_id=item["name"],
            source_ref=self._source(),
            vendor_extensions=_extensions(item, frozenset()),
            comment=_comment(item),
        )
        self.ctx.applications.append(application)
        return Ref("application", application.id)

    def _time(self, item: Json) -> Ref:
        start = None if item.get("start-now") else _moment(item.get("start"))
        end = None if item.get("end-never") else _moment(item.get("end"))
        cyclic = {
            key: item[key] for key in ("hours-ranges", "recurrence", "members") if item.get(key)
        }
        schedule = Schedule(
            id=self.ctx.make("schedule", str(item["uid"])),
            name=item["name"],
            start=start,
            end=end,
            recurrence=json.dumps(cyclic, sort_keys=True, ensure_ascii=False) if cyclic else None,
            source_ref=self._source(),
            vendor_extensions=_extensions(item, frozenset()),
            comment=_comment(item),
        )
        self.ctx.schedules.append(schedule)
        return Ref("schedule", schedule.id)

    # --- Services ------------------------------------------------------------------------------

    def _service(self, item: Json) -> Ref:
        try:
            if kind_of(item) == SERVICE_GROUP_TYPE:
                return Ref("service", self._service_group(item))
            return Ref("service", self._simple_service(item))
        except ValueError:
            self.ctx.state.issue(
                Severity.WARNING,
                "service.opaque",
                f"Service « {item['name']} » ({kind_of(item)}) : non représentable par des ports, "
                "traité comme opaque.",
            )
            return Ref("service", self._opaque_service(item))

    def _service_group(self, item: Json) -> str:
        members, extra = self._members(item, self.service)
        extensions = _extensions(item, _MODELED["group"])
        if extra:
            extensions[EXT_EXTRA_MEMBERS] = extra
        return self.ctx.add_service_group(
            ServiceGroup(
                id=self.ctx.make("service_group", str(item["uid"])),
                name=item["name"],
                member_ids=members,
                source_ref=self._source(),
                vendor_extensions=extensions,
                comment=_comment(item),
            )
        )

    def _simple_service(self, item: Json) -> str:
        family, fields = _service_fields(item)
        return self.ctx.add_service(
            ServiceObject(
                id=self.ctx.make("service", str(item["uid"])),
                name=item["name"],
                source_ref=self._source(),
                vendor_extensions=_extensions(item, _MODELED[family]),
                comment=_comment(item),
                **fields,
            )
        )


# --- Lecture des valeurs -----------------------------------------------------------------------


def _label(raw: object) -> str:
    """Libellé d'une référence, même mal formée."""
    if isinstance(raw, dict):
        raw = raw.get("name") or raw.get("uid")
    text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, default=str)
    return text[:1000] or "(vide)"


def _comment(item: Json) -> str | None:
    comment = item.get("comments")
    return comment if isinstance(comment, str) and comment else None


def _extensions(item: Json, modeled: frozenset[str]) -> dict[str, JsonValue]:
    """Identité et attributs non modélisés d'un objet."""
    result: dict[str, JsonValue] = {EXT_UID: str(item["uid"]), EXT_TYPE: kind_of(item)}
    settings = {k: v for k, v in item.items() if k not in modeled and k not in IDENTITY}
    if settings:
        result[EXT_SETTINGS] = settings
    if domain_of(item) == PREDEFINED_DOMAIN:
        result[EXT_PREDEFINED] = True
    return result


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _address_values(item: Json) -> tuple[str, list[dict[str, Any]]]:
    """Famille d'attributs lus et valeurs NIR (IPv4 puis IPv6) d'un objet adresse.

    Raises:
        ValueError: valeur incohérente ou type sans adresse.
    """
    kind = kind_of(item)
    if kind in HOST_TYPES:
        texts = [_text(item.get(key)) for key in ("ipv4-address", "ipv6-address")]
        hosts = [str(ipaddress.ip_address(text)) for text in texts if text]
        return "host", [{"kind": AddressKind.HOST, "value": text} for text in hosts]
    if kind == "network":
        return "network", _networks(item)
    if kind in RANGE_TYPES:
        return "range", _ranges(item)
    if kind == "wildcard":
        fields = {"value": item.get("ipv4-address"), "value_end": item.get("ipv4-mask-wildcard")}
        if item.get("ipv6-address") or not all(isinstance(v, str) for v in fields.values()):
            msg = "masque générique non pris en charge"
            raise ValueError(msg)
        return "wildcard", [{"kind": AddressKind.WILDCARD, **fields}]
    if kind == "dns-domain":
        name = str(item["name"]).strip(".")
        prefix = "*." if item.get("is-sub-domain") is True else ""
        return "dns-domain", [{"kind": AddressKind.FQDN, "value": prefix + name}]
    msg = f"type sans adresse : {kind}"
    raise ValueError(msg)


def _networks(item: Json) -> list[dict[str, Any]]:
    found = []
    for subnet_key, length_key in (("subnet4", "mask-length4"), ("subnet6", "mask-length6")):
        subnet = _text(item.get(subnet_key))
        if subnet is None:
            continue
        length = item.get(length_key)
        if length is None and subnet_key == "subnet4":
            length = item.get("subnet-mask")
        network = ipaddress.ip_network(f"{subnet}/{length}", strict=True)
        found.append({"kind": AddressKind.NETWORK, "value": str(network)})
    return found


def _ranges(item: Json) -> list[dict[str, Any]]:
    found = []
    for family in ("ipv4", "ipv6"):
        first = _text(item.get(f"{family}-address-first"))
        last = _text(item.get(f"{family}-address-last"))
        if first is None and last is None:
            continue
        if first is None or last is None:
            msg = "plage incomplète"
            raise ValueError(msg)
        found.append({"kind": AddressKind.RANGE, "value": first, "value_end": last})
    return found


def _service_fields(item: Json) -> tuple[str, dict[str, Any]]:
    """Famille d'attributs lus et champs NIR d'un service.

    Raises:
        ValueError: service non représentable par protocole, ports ou type ICMP.
    """
    kind = kind_of(item)
    if kind in PORT_SERVICES:
        port = parse_ports(item.get("port"))
        source = item.get("source-port")
        return "port", {
            "protocol": PORT_SERVICES[kind],
            "destination_ports": (port,),
            "source_ports": (parse_ports(source),) if source else (),
        }
    if kind in ICMP_SERVICES:
        fields = {
            "protocol": ICMP_SERVICES[kind],
            "icmp_type": _integer(item.get("icmp-type")),
            "icmp_code": _integer(item.get("icmp-code")),
        }
        return "icmp", fields
    protocol = _integer(item.get("ip-protocol"))
    if kind == OTHER_SERVICE and protocol is not None and not item.get("match"):
        return "other", {"protocol": protocol}
    msg = f"service non représentable : {kind}"
    raise ValueError(msg)


def _integer(value: object) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, int | str):
        msg = "nombre attendu"
        raise ValueError(msg)
    return int(value)


def parse_ports(value: object) -> PortRange:
    """Plage de ports Check Point : ``80``, ``80-90``, ``>1023`` ou ``<1024``.

    Raises:
        ValueError: expression illisible ou hors domaine.
    """
    match = _PORT_RE.match(value if isinstance(value, str) else str(value))
    if match is None or (match[1] and match[3]):
        msg = "plage de ports illisible"
        raise ValueError(msg)
    first = int(match[2])
    if match[1] == ">":
        return PortRange(start=first + 1, end=MAX_PORT)
    if match[1] == "<":
        return PortRange(start=0, end=first - 1)
    return PortRange(start=first, end=int(match[3] or first))


def _moment(value: object) -> datetime | None:
    """Horodatage d'un objet ``time`` (millisecondes depuis 1970), en UTC."""
    posix = value.get("posix") if isinstance(value, dict) else None
    if not isinstance(posix, int) or isinstance(posix, bool):
        return None
    try:
        return datetime.fromtimestamp(posix / 1000, UTC)
    except ValueError, OverflowError, OSError:
        return None
