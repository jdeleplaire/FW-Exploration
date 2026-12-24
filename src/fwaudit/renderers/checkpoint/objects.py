"""Rendu des objets du NIR au format de la Management API (ADR-0017)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Final

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    PortRange,
    RefList,
    Schedule,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
)
from fwaudit.model.policy import Context
from fwaudit.model.report import Severity
from fwaudit.renderers.checkpoint.state import RenderState, settings_of, uid_of
from fwaudit.vendors.checkpoint import (
    ANY,
    EXCLUSION_TYPE,
    EXT_EXTRA_MEMBERS,
    EXT_IMPLICIT,
    EXT_OPAQUE,
    EXT_TIMES,
    EXT_TYPE,
    EXT_UID,
    EXT_UNRESOLVED,
    GROUP_TYPE,
    ICMP_SERVICES,
    OTHER_SERVICE,
    PORT_SERVICES,
    ROLE_TYPE,
    SERVICE_GROUP_TYPE,
    ZONE_TYPE,
    Json,
    as_strings,
    derived_uid,
)

IPV6: Final = 6
_KIND_TYPES: Final = {
    AddressKind.HOST: "host",
    AddressKind.NETWORK: "network",
    AddressKind.RANGE: "address-range",
    AddressKind.WILDCARD: "wildcard",
    AddressKind.FQDN: "dns-domain",
}
_PORT_TYPES: Final = {number: name for name, number in PORT_SERVICES.items()}
_ICMP_TYPES: Final = {number: name for name, number in ICMP_SERVICES.items()}


@dataclass
class ObjectWriter:
    """Écrit les objets d'un contexte et traduit ses références."""

    context: Context
    state: RenderState
    elements: dict[str, NirElement] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Indexe les éléments du contexte."""
        self.elements = {element.id: element for element in iter_elements(self.context)}

    def write_all(self) -> None:
        """Tous les objets du contexte, sauf les éléments implicites (écrits s'ils sont cités)."""
        ctx = self.context
        groups: tuple[tuple[NirElement, ...], ...] = (
            ctx.zones,
            ctx.addresses,
            ctx.address_groups,
            ctx.services,
            ctx.service_groups,
            ctx.applications,
            ctx.schedules,
            ctx.user_groups,
        )
        for element in (item for group in groups for item in group):
            if not element.vendor_extensions.get(EXT_IMPLICIT):
                self._write(element)

    # --- Références ----------------------------------------------------------------------------

    def reference(self, element_id: str) -> str:
        """Référence Check Point d'un élément du contexte."""
        element = self.elements[element_id]
        if isinstance(element, AddressObject) and element.kind is AddressKind.ANY:
            return ANY
        if element.vendor_extensions.get(EXT_IMPLICIT):
            self._write(element)
        return uid_of(element)

    def references(self, refs: RefList) -> list[str]:
        """Références d'une colonne (« Any » explicite)."""
        if refs == "any":
            return [ANY]
        found = list(dict.fromkeys(self.reference(ref) for ref in refs))
        return [ANY] if ANY in found else found

    def single(self, refs: RefList) -> str:
        """Référence unique d'une colonne NAT ; plusieurs objets sont réunis dans un groupe."""
        found = self.references(refs)
        if len(found) == 1:
            return found[0]
        first = self.elements[refs[0]]
        is_service = isinstance(first, ServiceObject | ServiceGroup)
        uid = derived_uid("nat-group", *sorted(found))
        self.state.emit(
            {
                "uid": uid,
                "name": f"groupe-nat-{uid[:8]}",
                "type": SERVICE_GROUP_TYPE if is_service else GROUP_TYPE,
                "members": found,
            }
        )
        return uid

    def times(self, schedule_id: str | None) -> list[str]:
        """Colonne « Time » d'une règle."""
        if schedule_id is None:
            return [ANY]
        parts = as_strings(self.elements[schedule_id].vendor_extensions.get(EXT_TIMES))
        return [uid_of(self.elements[p]) for p in parts if p in self.elements] or [
            self.reference(schedule_id)
        ]

    # --- Objets --------------------------------------------------------------------------------

    def _write(self, element: NirElement) -> None:
        extensions = element.vendor_extensions
        if extensions.get(EXT_UNRESOLVED) and EXT_UID in extensions:
            return  # absent de l'export d'origine : seule sa référence est réécrite
        body = self._body(element)
        if body is None:
            return
        name = element.name
        if extensions.get(EXT_IMPLICIT):
            name = f"{name[:900]} {uid_of(element)[:8]}"
        item: Json = {**settings_of(extensions), "uid": uid_of(element), "name": name, **body}
        if element.comment:
            item["comments"] = element.comment
        if element.tags and "tags" not in item:
            item["tags"] = list(element.tags)
        self.state.emit(item)

    def _body(self, element: NirElement) -> Json | None:
        """Type et attributs modélisés d'un objet ; ``None`` s'il n'a pas d'équivalent."""
        extensions = element.vendor_extensions
        kind = extensions.get(EXT_TYPE)
        if extensions.get(EXT_OPAQUE):
            return {"type": kind}
        if isinstance(element, AddressObject | AddressGroup):
            return self._network(element)
        if isinstance(element, ServiceObject | ServiceGroup):
            return self._service(element)
        if isinstance(element, Zone):
            return {"type": kind or ZONE_TYPE}
        if isinstance(element, Schedule):
            return {"type": kind} if kind else _schedule(element)
        return self._identity(element)

    def _identity(self, element: NirElement) -> Json | None:
        """Rôle d'accès ou application."""
        kind = element.vendor_extensions.get(EXT_TYPE)
        if kind:
            return {"type": kind}
        if isinstance(element, UserGroup):
            self.state.issue(
                Severity.LOSS,
                "identity",
                f"Groupe d'utilisateurs « {element.name} » : rôle d'accès créé sans sa source "
                "d'identité, à compléter.",
                element.id,
            )
            return {"type": ROLE_TYPE, "users": list(element.members)}
        if isinstance(element, Application):
            self.state.issue(
                Severity.LOSS,
                "application",
                f"Application « {element.name} » : à faire correspondre à une application Check "
                "Point.",
                element.id,
            )
            return {"type": "application-site"}
        return None  # pragma: no cover - tous les types d'objets sont traités

    def _network(self, element: AddressObject | AddressGroup) -> Json | None:
        if isinstance(element, AddressGroup):
            return self._address_group(element)
        if element.kind is AddressKind.ANY:
            return None
        kind = element.vendor_extensions.get(EXT_TYPE) or _KIND_TYPES[element.kind]
        return {"type": kind, **_address_fields(element, self.state)}

    def _address_group(self, element: AddressGroup) -> Json:
        kind = element.vendor_extensions.get(EXT_TYPE)
        if element.dynamic_filter is not None:
            self.state.issue(
                Severity.LOSS,
                "address.dynamic",
                f"Groupe dynamique « {element.name} » : rendu en objet dynamique, à redéfinir.",
                element.id,
            )
            return {"type": "dynamic-object"}
        if kind == EXCLUSION_TYPE:
            return {"type": kind}  # « include » et « except » figurent dans les attributs conservés
        if kind and kind != GROUP_TYPE:  # objet double pile : une valeur par famille d'adresses
            fields: Json = {"type": kind}
            for member in element.member_ids:
                part = self.elements[member]
                if isinstance(part, AddressObject):
                    fields.update(_address_fields(part, self.state))
            return fields
        return self._members(element, GROUP_TYPE)

    def _members(self, element: AddressGroup | ServiceGroup, kind: str) -> Json:
        members = [self.reference(member) for member in element.member_ids]
        members.extend(as_strings(element.vendor_extensions.get(EXT_EXTRA_MEMBERS)))
        return {"type": kind, "members": list(dict.fromkeys(members))}

    def _service(self, element: ServiceObject | ServiceGroup) -> Json:
        if isinstance(element, ServiceGroup):
            return self._members(element, SERVICE_GROUP_TYPE)
        if element.protocol in _ICMP_TYPES:
            fields: Json = {"type": _ICMP_TYPES[element.protocol]}
            if element.icmp_type is not None:
                fields["icmp-type"] = element.icmp_type
            if element.icmp_code is not None:
                fields["icmp-code"] = element.icmp_code
            return fields
        generic = element.vendor_extensions.get(EXT_TYPE) == OTHER_SERVICE
        if element.protocol not in _PORT_TYPES or (generic and not element.destination_ports):
            return {"type": OTHER_SERVICE, "ip-protocol": element.protocol}
        kind = _PORT_TYPES[element.protocol]
        destinations = element.destination_ports or (PortRange(start=0, end=65535),)
        sources: tuple[PortRange | None, ...] = element.source_ports or (None,)
        pairs = [_ports(source, target) for source in sources for target in destinations]
        if len(pairs) == 1:
            return {"type": kind, **pairs[0]}
        members = []
        for index, pair in enumerate(pairs, start=1):
            uid = derived_uid(element.id, str(index))
            self.state.emit({"uid": uid, "name": f"{element.name}_{index}", "type": kind, **pair})
            members.append(uid)
        return {"type": SERVICE_GROUP_TYPE, "members": members}


def _ports(source: PortRange | None, target: PortRange) -> Json:
    fields: Json = {"port": _range_text(target)}
    if source is not None:
        fields["source-port"] = _range_text(source)
    return fields


def _range_text(ports: PortRange) -> str:
    return str(ports.start) if ports.start == ports.end else f"{ports.start}-{ports.end}"


def _address_fields(element: AddressObject, state: RenderState) -> Json:
    """Attributs d'adresse de la Management API."""
    value, end = str(element.value), element.value_end
    if element.kind is AddressKind.FQDN:
        if value.strip(".") != element.name.strip("."):
            sub_domain = value == f"*.{element.name.strip('.')}"
            if not sub_domain:
                state.issue(
                    Severity.WARNING,
                    "address.fqdn",
                    f"Domaine « {value} » : un domaine Check Point porte son nom de domaine, "
                    f"« {element.name} » doit être renommé.",
                    element.id,
                )
            return {"is-sub-domain": sub_domain}
        return {"is-sub-domain": False}
    if element.kind is AddressKind.WILDCARD:
        return {"ipv4-address": value, "ipv4-mask-wildcard": end}
    if element.kind is AddressKind.NETWORK:
        network = ipaddress.ip_network(value)
        digit = "6" if network.version == IPV6 else "4"
        return {
            f"subnet{digit}": str(network.network_address),
            f"mask-length{digit}": network.prefixlen,
        }
    family = "ipv6" if ipaddress.ip_address(value).version == IPV6 else "ipv4"
    if element.kind is AddressKind.HOST:
        return {f"{family}-address": value}
    return {f"{family}-address-first": value, f"{family}-address-last": end}


def _schedule(element: Schedule) -> Json:
    """Objet ``time`` d'une plage d'un autre constructeur."""
    fields: Json = {
        "type": "time",
        "start-now": element.start is None,
        "end-never": element.end is None,
    }
    for key, moment in (("start", element.start), ("end", element.end)):
        if moment is not None:
            fields[key] = {
                "iso-8601": moment.isoformat(),
                "posix": int(moment.timestamp() * 1000),
            }
    if element.recurrence:
        fields["comments"] = f"Récurrence à ressaisir : {element.recurrence}"
    return fields
