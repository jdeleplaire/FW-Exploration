"""État d'analyse et accumulateur de contexte des parseurs Cisco (ADR-0018)."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import JsonValue

from fwaudit.model.base import NirElement, SourceRef, make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    Interface,
    PortRange,
    Schedule,
    SecurityProfileRef,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
)
from fwaudit.model.policy import AdminAccess, Context, NatRulebase, Route, Rulebase, UnparsedBlock
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.parsers.cisco.blocks import Block
from fwaudit.vendors.cisco import (
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_LITERAL,
    EXT_REFERENCED,
    EXT_SOURCE,
    EXT_UNRESOLVED,
    PROTOCOL_NAMES,
    labels_of,
)
from fwaudit.vendors.provenance import digest

Range = tuple[int, int]


@dataclass
class ParseState:
    """État partagé d'une analyse.

    Attributes:
        filename: nom du fichier importé.
        key: clé d'empreinte des secrets.
        issues: points relevés.
    """

    filename: str
    key: bytes
    issues: list[ConversionIssue] = field(default_factory=list)
    _seen: set[tuple[str, str]] = field(default_factory=set)

    def issue(
        self,
        severity: Severity,
        feature: str,
        explanation: str,
        element_id: str | None = None,
    ) -> None:
        """Ajoute un point au rapport, une seule fois."""
        if (feature, explanation) in self._seen:
            return
        self._seen.add((feature, explanation))
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )

    def source(self, blocks: Sequence[Block] = ()) -> SourceRef:
        """Emplacement d'origine d'un élément (premier et dernier bloc)."""
        if not blocks:
            return SourceRef(file=self.filename)
        return SourceRef(
            file=self.filename,
            line_start=min(b.line for b in blocks),
            line_end=max(b.last_line for b in blocks),
        )


def source_ext(blocks: Iterable[Block]) -> dict[str, JsonValue]:
    """Extension portant les lignes d'origine de ``blocks``, marqués comme lus."""
    lines: list[JsonValue] = []
    for block in blocks:
        block.used = True
        lines.append([block.rank, block.text])
    return {EXT_SOURCE: lines}


@dataclass
class ContextBuilder:
    """Accumulateur des éléments d'un contexte avant validation."""

    context_id: str
    name: str
    kind: str
    state: ParseState
    extensions: dict[str, JsonValue] = field(default_factory=dict)
    interfaces: list[Interface] = field(default_factory=list)
    zones: dict[str, Zone] = field(default_factory=dict)
    routes: list[Route] = field(default_factory=list)
    addresses: dict[str, AddressObject] = field(default_factory=dict)
    address_groups: dict[str, AddressGroup] = field(default_factory=dict)
    services: dict[str, ServiceObject] = field(default_factory=dict)
    service_groups: dict[str, ServiceGroup] = field(default_factory=dict)
    applications: dict[str, Application] = field(default_factory=dict)
    schedules: dict[str, Schedule] = field(default_factory=dict)
    user_groups: dict[str, UserGroup] = field(default_factory=dict)
    profiles: dict[str, SecurityProfileRef] = field(default_factory=dict)
    rulebases: list[Rulebase] = field(default_factory=list)
    nat_rulebases: list[NatRulebase] = field(default_factory=list)
    admin_access: AdminAccess | None = None
    unparsed: list[UnparsedBlock] = field(default_factory=list)
    cited: set[str] = field(default_factory=set)  # objets développés dans une règle

    def make(self, kind: str, *parts: str) -> str:
        """Identifiant NIR d'un élément du contexte."""
        return make_id(kind, self.context_id, "\x1f".join(parts))

    # --- Éléments implicites -------------------------------------------------------------------

    def zone(self, name: str) -> str:
        """Zone d'une interface nommée (créée si elle n'est pas définie)."""
        if name not in self.zones:
            self.zones[name] = Zone(
                id=self.make("zone", name),
                name=name,
                source_ref=self.state.source(),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.zones[name].id

    def literal(self, kind: AddressKind, value: str, end: str | None, text: str) -> str:
        """Objet adresse implicite pour une valeur écrite en clair.

        Raises:
            ValueError: valeur invalide.
        """
        element_id = self.make("address", "literal", kind.value, value, end or "", text)
        if element_id not in self.addresses:
            self.addresses[element_id] = AddressObject(
                id=element_id,
                name=text.removeprefix("host "),
                kind=kind,
                value=value,
                value_end=end,
                source_ref=self.state.source(),
                vendor_extensions={EXT_IMPLICIT: True, EXT_LITERAL: text},
            )
        return element_id

    def literal_host(self, value: str) -> str:
        """Hôte écrit en clair."""
        address = str(ipaddress.ip_address(value))
        return self.literal(AddressKind.HOST, address, None, f"host {address}")

    def service(
        self,
        protocol: int,
        sources: Sequence[Range] = (),
        destinations: Sequence[Range] = (),
        icmp: tuple[int | None, int | None] = (None, None),
    ) -> str:
        """Objet service implicite.

        Raises:
            ValueError: combinaison invalide.
        """
        name = service_name(protocol, sources, destinations, icmp)
        element_id = self.make("service", "literal", name)
        if element_id not in self.services:
            self.services[element_id] = ServiceObject(
                id=element_id,
                name=name,
                protocol=protocol,
                source_ports=tuple(PortRange(start=a, end=b) for a, b in sources),
                destination_ports=tuple(PortRange(start=a, end=b) for a, b in destinations),
                icmp_type=icmp[0],
                icmp_code=icmp[1],
                source_ref=self.state.source(),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return element_id

    def unresolved(self, name: str, reason: str) -> str:
        """Groupe opaque pour un nom d'adresse dont la valeur est inconnue : jamais « any »."""
        element_id = self.make("address_group", "unresolved", name)
        if element_id not in self.address_groups:
            self.address_groups[element_id] = AddressGroup(
                id=element_id,
                name=name,
                dynamic_filter=f"non résolu : {name}",
                source_ref=self.state.source(),
                vendor_extensions={EXT_UNRESOLVED: True},
            )
            self.state.issue(
                Severity.WARNING, "object.unresolved", f"Objet « {name} » : {reason}.", element_id
            )
        return element_id

    def user(self, name: str) -> str:
        """Utilisateur ou groupe d'identité cité par une règle."""
        element_id = self.make("user_group", name)
        self.user_groups.setdefault(
            element_id,
            UserGroup(id=element_id, name=name, vendor_extensions={EXT_IMPLICIT: True}),
        )
        return element_id

    # --- Production ----------------------------------------------------------------------------

    def _mark_referenced(self) -> None:
        """Signale les objets cités par une commande non analysée, ou développés dans une règle."""
        words = {word for block in self.unparsed for word in block.text.split()}
        tables: tuple[dict[str, Any], ...] = (
            self.addresses,
            self.address_groups,
            self.services,
            self.service_groups,
        )
        for table in tables:
            for element_id, element in table.items():
                cited = element.name in words or element_id in self.cited
                if cited and not element.vendor_extensions.get(EXT_IMPLICIT):
                    extensions = {**element.vendor_extensions, EXT_REFERENCED: True}
                    table[element_id] = element.model_copy(update={"vendor_extensions": extensions})

    def build(self) -> Context:
        """Contexte NIR validé, chaque élément lu portant l'empreinte de ses faits."""
        self._mark_referenced()
        context = Context(
            id=self.context_id,
            name=self.name,
            kind=self.kind,
            vendor_extensions=self.extensions,
            interfaces=tuple(self.interfaces),
            zones=tuple(self.zones.values()),
            routes=tuple(self.routes),
            addresses=tuple(self.addresses.values()),
            address_groups=tuple(self.address_groups.values()),
            services=tuple(self.services.values()),
            service_groups=tuple(self.service_groups.values()),
            applications=tuple(self.applications.values()),
            schedules=tuple(self.schedules.values()),
            user_groups=tuple(self.user_groups.values()),
            security_profiles=tuple(self.profiles.values()),
            rulebases=tuple(self.rulebases),
            nat_rulebases=tuple(self.nat_rulebases),
            admin_access=self.admin_access,
            unparsed=tuple(self.unparsed),
        )
        return _with_digests(context)


def _with_digests(context: Context) -> Context:
    """Ajoute l'empreinte de ses faits à chaque élément qui porte des lignes d'origine."""
    labels = labels_of(context)

    def sign[T: NirElement](element: T) -> T:
        update: dict[str, object] = {}
        if EXT_SOURCE in element.vendor_extensions:
            update["vendor_extensions"] = {
                **element.vendor_extensions,
                EXT_DIGEST: digest(element, labels),
            }
        if isinstance(element, Rulebase | NatRulebase):
            update["rules"] = tuple(sign(rule) for rule in element.rules)
        return element.model_copy(update=update) if update else element

    return context.model_copy(
        update={
            "interfaces": tuple(map(sign, context.interfaces)),
            "routes": tuple(map(sign, context.routes)),
            "addresses": tuple(map(sign, context.addresses)),
            "address_groups": tuple(map(sign, context.address_groups)),
            "services": tuple(map(sign, context.services)),
            "service_groups": tuple(map(sign, context.service_groups)),
            "schedules": tuple(map(sign, context.schedules)),
            "rulebases": tuple(map(sign, context.rulebases)),
            "nat_rulebases": tuple(map(sign, context.nat_rulebases)),
            "admin_access": sign(context.admin_access) if context.admin_access else None,
        }
    )


def _ranges(ports: Sequence[Range]) -> str:
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)


def service_name(
    protocol: int,
    sources: Sequence[Range],
    destinations: Sequence[Range],
    icmp: tuple[int | None, int | None],
) -> str:
    """Nom lisible d'un service écrit en clair (``tcp/443``, ``udp/src:53``, ``icmp/8``)."""
    parts = [PROTOCOL_NAMES.get(protocol, str(protocol))]
    if sources:
        parts.append(f"src:{_ranges(sources)}")
    if destinations:
        parts.append(_ranges(destinations))
    parts.extend(str(value) for value in icmp if value is not None)
    return "/".join(parts)
