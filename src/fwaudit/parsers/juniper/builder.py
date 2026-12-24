"""État d'analyse et accumulateur de contexte du parseur Junos (ADR-0019)."""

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
from fwaudit.parsers.juniper.lexer import Statement
from fwaudit.parsers.juniper.tree import Node
from fwaudit.vendors.juniper import (
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_PREDEFINED,
    EXT_REFERENCED,
    EXT_SOURCE,
    EXT_UNRESOLVED,
    PROTOCOL_NAMES,
    labels_of,
)
from fwaudit.vendors.provenance import digest

Ports = tuple[tuple[int, int], ...]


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

    def source(self, statements: Iterable[Statement] = ()) -> SourceRef:
        """Emplacement d'origine d'un élément."""
        lines = [s.line for s in statements if s.line]
        if not lines:
            return SourceRef(file=self.filename)
        return SourceRef(file=self.filename, line_start=min(lines), line_end=max(lines))


@dataclass
class ContextBuilder:
    """Accumulateur des éléments d'un contexte avant validation.

    Attributes:
        root: racine des instructions du contexte.
        prefix: chemin du système logique, vide pour l'instance principale.
    """

    context_id: str
    name: str
    kind: str
    state: ParseState
    root: Node
    prefix: tuple[str, ...] = ()
    extensions: dict[str, JsonValue] = field(default_factory=dict)
    interfaces: dict[str, Interface] = field(default_factory=dict)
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

    def make(self, kind: str, *parts: str) -> str:
        """Identifiant NIR d'un élément du contexte."""
        return make_id(kind, self.context_id, "\x1f".join(parts))

    # --- Éléments implicites -------------------------------------------------------------------

    def zone(self, name: str, **extensions: JsonValue) -> str:
        """Zone citée (créée si elle n'est pas définie)."""
        if name not in self.zones:
            self.zones[name] = Zone(
                id=self.make("zone", name),
                name=name,
                source_ref=self.state.source(),
                vendor_extensions=extensions or {EXT_UNRESOLVED: True},
            )
        return self.zones[name].id

    def interface(self, name: str) -> str:
        """Interface logique citée (créée si elle n'est pas définie)."""
        full = name if "." in name else f"{name}.0"
        if full not in self.interfaces:
            self.interfaces[full] = Interface(
                id=self.make("interface", full),
                name=full,
                source_ref=self.state.source(),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.interfaces[full].id

    def literal(self, value: str, end: str | None = None) -> str:
        """Objet adresse implicite pour un préfixe ou une plage écrits en clair.

        Raises:
            ValueError: valeur invalide.
        """
        kind, first, last = prefix_value(value, end)
        name = f"{first}-{last}" if last else first
        element_id = self.make("address", "literal", kind.value, name)
        if element_id not in self.addresses:
            self.addresses[element_id] = AddressObject(
                id=element_id,
                name=name,
                kind=kind,
                value=first,
                value_end=last,
                source_ref=self.state.source(),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return element_id

    def service(
        self,
        protocol: int,
        destinations: Ports = (),
        sources: Ports = (),
        icmp: tuple[int | None, int | None] = (None, None),
        predefined: str | None = None,
    ) -> str:
        """Objet service implicite, ou application prédéfinie ``predefined``.

        Raises:
            ValueError: combinaison invalide.
        """
        name = predefined or service_name(protocol, destinations, sources, icmp)
        element_id = self.make("service", "predefined" if predefined else "literal", name)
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
                vendor_extensions={EXT_PREDEFINED if predefined else EXT_IMPLICIT: True},
            )
        return element_id

    def unresolved_address(self, name: str, reason: str) -> str:
        """Groupe opaque pour un nom dont la valeur est inconnue : jamais « any »."""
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
                Severity.WARNING, "object.unresolved", f"Adresse « {name} » : {reason}.", element_id
            )
        return element_id

    def user(self, name: str) -> str:
        """Identité citée par une politique."""
        element_id = self.make("user_group", name)
        self.user_groups.setdefault(
            element_id,
            UserGroup(id=element_id, name=name, vendor_extensions={EXT_IMPLICIT: True}),
        )
        return element_id

    # --- Production ----------------------------------------------------------------------------

    def _mark_referenced(self) -> None:
        """Signale les objets cités par une instruction non analysée."""
        words = {word for block in self.unparsed for word in block.text.split()}
        tables: tuple[dict[str, Any], ...] = (
            self.addresses,
            self.address_groups,
            self.services,
            self.service_groups,
        )
        for table in tables:
            for key, element in table.items():
                if element.name in words and EXT_SOURCE in element.vendor_extensions:
                    extensions = {**element.vendor_extensions, EXT_REFERENCED: True}
                    table[key] = element.model_copy(update={"vendor_extensions": extensions})

    def build(self) -> Context:
        """Contexte NIR validé, chaque élément lu portant l'empreinte de ses faits."""
        self._mark_referenced()
        context = Context(
            id=self.context_id,
            name=self.name,
            kind=self.kind,
            vendor_extensions=self.extensions,
            interfaces=tuple(self.interfaces.values()),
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
        if EXT_SOURCE not in element.vendor_extensions:
            return element
        extensions = {**element.vendor_extensions, EXT_DIGEST: digest(element, labels)}
        return element.model_copy(update={"vendor_extensions": extensions})

    tables = ("interfaces", "zones", "routes", "addresses", "address_groups", "services")
    update: dict[str, object] = {
        name: tuple(sign(element) for element in getattr(context, name))
        for name in (*tables, "service_groups", "schedules")
    }
    update["rulebases"] = tuple(
        rb.model_copy(update={"rules": tuple(map(sign, rb.rules))}) for rb in context.rulebases
    )
    update["nat_rulebases"] = tuple(
        rb.model_copy(update={"rules": tuple(map(sign, rb.rules))}) for rb in context.nat_rulebases
    )
    update["admin_access"] = sign(context.admin_access) if context.admin_access else None
    return context.model_copy(update=update)


def prefix_value(value: str, end: str | None = None) -> tuple[AddressKind, str, str | None]:
    """Nature et valeur canonique d'un préfixe (``192.0.2.1/32`` est un hôte) ou d'une plage.

    Raises:
        ValueError: valeur invalide.
    """
    try:
        first = ipaddress.ip_interface(value)
        last = ipaddress.ip_interface(end) if end is not None else None
    except ValueError as error:
        msg = f"adresse « {value} » non comprise"
        raise ValueError(msg) from error
    if last is not None and last.ip != first.ip:
        return AddressKind.RANGE, str(first.ip), str(last.ip)
    if last is not None or first.network.prefixlen == first.network.max_prefixlen:
        return AddressKind.HOST, str(first.ip), None
    return AddressKind.NETWORK, str(first.network), None


def _ranges(ports: Sequence[tuple[int, int]]) -> str:
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)


def service_name(
    protocol: int, destinations: Ports, sources: Ports, icmp: tuple[int | None, int | None]
) -> str:
    """Nom lisible d'un service écrit en clair (``tcp/443``, ``udp/src:53``, ``icmp/8``)."""
    parts = [PROTOCOL_NAMES.get(protocol, str(protocol))]
    if sources:
        parts.append(f"src:{_ranges(sources)}")
    if destinations:
        parts.append(_ranges(destinations))
    parts.extend(str(value) for value in icmp if value is not None)
    return "/".join(parts)
