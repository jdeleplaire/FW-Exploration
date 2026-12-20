"""État d'analyse PAN-OS : rapport, résolution des noms et construction des contextes NIR.

Un contexte NIR correspond à un vsys. Les objets de ``<shared>`` sont recopiés dans chaque
contexte (identifiants propres au contexte, extension ``paloalto.scope = shared``) : chaque
contexte reste autonome et vérifiable seul, et le renderer ne les écrit qu'une fois.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import SourceRef, make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    Interface,
    Schedule,
    SecurityProfileRef,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
)
from fwaudit.model.policy import (
    AdminAccess,
    Context,
    NatRulebase,
    Route,
    Rulebase,
    UnparsedBlock,
)
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.parsers.paloalto.walker import Walker, path_steps
from fwaudit.vendors.paloalto import (
    EXT_IMPLICIT,
    EXT_LITERAL,
    EXT_SCOPE,
    EXT_UNRESOLVED,
    EXT_VALUE,
    SHARED,
)


@dataclass
class ParseState:
    """État partagé d'une analyse.

    Attributes:
        walker: suivi des nœuds compris.
        filename: nom du fichier importé.
        fingerprint_key: clé d'empreinte des secrets.
        issues: points relevés.
        origins: nœud d'origine de chaque nœud recopié (configuration superposée des templates
            Panorama), pour que la référence d'origine désigne le fichier importé.
    """

    walker: Walker
    filename: str
    fingerprint_key: bytes
    issues: list[ConversionIssue] = field(default_factory=list)
    origins: dict[Element, Element] = field(default_factory=dict)

    def issue(
        self,
        severity: Severity,
        feature: str,
        explanation: str,
        element_id: str | None = None,
    ) -> None:
        """Ajoute un point au rapport."""
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )

    def origin(self, element: Element) -> Element:
        """Nœud du fichier importé dont ``element`` est la copie (ou ``element`` lui-même)."""
        return self.origins.get(element, element)

    def source(self, element: Element) -> SourceRef:
        """Référence d'origine de ``element`` (ligne et chemin lisible)."""
        element = self.origin(element)
        steps = path_steps(element)
        xpath = "/" + "/".join(f"{t}[@name='{n}']" if n is not None else t for t, n in steps)
        line = element.sourceline
        return SourceRef(
            file=self.filename,
            line_start=int(line) if line else None,
            line_end=int(line) if line else None,
            xpath=xpath,
        )


@dataclass
class Namespace:
    """Table nom → identifiant d'une catégorie, avec repli sur ``<shared>``.

    Attributes:
        local: noms définis dans le vsys (prioritaires).
        shared: noms définis dans ``<shared>``.
    """

    local: dict[str, str] = field(default_factory=dict)
    shared: dict[str, str] = field(default_factory=dict)

    def get(self, name: str) -> str | None:
        """Identifiant désigné par ``name``, ou ``None``."""
        return self.local.get(name) or self.shared.get(name)


@dataclass
class AddressValue:
    """Valeur d'adresse PAN-OS convertie pour le NIR.

    Attributes:
        kind: nature NIR.
        value: valeur principale normalisée.
        value_end: fin de plage ou masque générique.
        original: valeur d'origine si elle a été normalisée.
    """

    kind: AddressKind
    value: str
    value_end: str | None = None
    original: str | None = None


def address_value(tag: str, raw: str) -> AddressValue:
    """Convertit une valeur ``ip-netmask``, ``ip-range``, ``fqdn`` ou ``ip-wildcard``.

    Raises:
        ValueError: valeur invalide ou balise inconnue.
    """
    if tag == "ip-netmask":
        if "/" not in raw:
            return AddressValue(AddressKind.HOST, str(ipaddress.ip_address(raw)))
        network = ipaddress.ip_network(raw, strict=False)
        original = None if str(network) == raw else raw
        return AddressValue(AddressKind.NETWORK, str(network), original=original)
    if tag == "ip-range":
        start, _, end = raw.partition("-")
        return AddressValue(AddressKind.RANGE, start.strip(), end.strip())
    if tag == "fqdn":
        return AddressValue(AddressKind.FQDN, raw)
    if tag == "ip-wildcard":
        base, _, mask = raw.partition("/")
        return AddressValue(AddressKind.WILDCARD, base, mask)
    raise ValueError(f"type d'adresse inconnu : {tag}")


def literal_address(raw: str) -> AddressValue | None:
    """Interprète une adresse écrite en clair dans une règle (IP, réseau, plage), sinon ``None``."""
    tag = "ip-range" if "-" in raw else "ip-netmask"
    try:
        value = address_value(tag, raw)
        AddressObject(id="address-" + "0" * 24, name=raw, **_address_fields(value))
    except ValueError:
        return None
    return value


def _address_fields(value: AddressValue) -> dict[str, Any]:
    return {"kind": value.kind, "value": value.value, "value_end": value.value_end}


@dataclass
class ContextBuilder:
    """Accumulateur des éléments d'un contexte (vsys) avant validation.

    Attributes:
        context_id: identifiant du contexte.
        name: nom du vsys.
        state: état d'analyse.
        device_id: identifiant de l'équipement (portée des interfaces et des routes).
        kind: nature du contexte (``vsys``, ou ``panorama`` pour la console elle-même).
        local_scope: portée des objets non partagés, si elle diffère du contexte (un niveau de
            device group Panorama).
        local_extensions: extensions des objets non partagés (provenance du niveau).
        object_extensions: extensions ajoutées à tout objet défini (ex. poussé par Panorama).
    """

    context_id: str
    name: str
    state: ParseState
    device_id: str
    kind: str = "vsys"
    extensions: dict[str, JsonValue] = field(default_factory=dict)
    local_scope: str | None = None
    local_extensions: dict[str, JsonValue] = field(default_factory=dict)
    object_extensions: dict[str, JsonValue] = field(default_factory=dict)
    interfaces: list[Interface] = field(default_factory=list)
    zones: list[Zone] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    addresses: list[AddressObject] = field(default_factory=list)
    address_groups: list[AddressGroup] = field(default_factory=list)
    services: list[ServiceObject] = field(default_factory=list)
    service_groups: list[ServiceGroup] = field(default_factory=list)
    applications: dict[str, Application] = field(default_factory=dict)
    schedules: list[Schedule] = field(default_factory=list)
    user_groups: dict[str, UserGroup] = field(default_factory=dict)
    profiles: dict[str, SecurityProfileRef] = field(default_factory=dict)
    rulebases: list[Rulebase] = field(default_factory=list)
    nat_rulebases: list[NatRulebase] = field(default_factory=list)
    admin_access: AdminAccess | None = None
    unparsed: list[UnparsedBlock] = field(default_factory=list)
    address_names: Namespace = field(default_factory=Namespace)
    service_names: Namespace = field(default_factory=Namespace)
    schedule_names: Namespace = field(default_factory=Namespace)
    zone_names: dict[str, str] = field(default_factory=dict)
    implicit_addresses: dict[str, str] = field(default_factory=dict)

    def scope(self, shared: bool) -> str:
        """Portée des identifiants d'objets : le contexte, ou sa copie de ``<shared>``."""
        if shared:
            return f"{self.context_id}/{SHARED}"
        return self.local_scope or self.context_id

    def scope_extensions(self, shared: bool) -> dict[str, JsonValue]:
        """Extensions marquant la provenance (``<shared>`` ou niveau local) d'un objet."""
        origin: dict[str, JsonValue] = {EXT_SCOPE: SHARED} if shared else self.local_extensions
        return {**origin, **self.object_extensions}

    # --- Références ----------------------------------------------------------------------------

    def address_ref(self, name: str, names: Namespace | None = None) -> str:
        """Identifiant désigné par un nom d'adresse, en créant au besoin un objet implicite.

        Un nom inconnu qui est une adresse en clair devient un objet littéral ; sinon un groupe
        dynamique opaque marqué « non résolu » (liste externe, région…) et signalé au rapport.
        """
        found = (names or self.address_names).get(name)
        if found is not None:
            return found
        if name in self.implicit_addresses:
            return self.implicit_addresses[name]
        literal = literal_address(name)
        if literal is not None:
            element_id = make_id("address", f"{self.context_id}/literal", name)
            extensions: dict[str, JsonValue] = {EXT_LITERAL: True}
            if literal.original is not None:
                extensions[EXT_VALUE] = literal.original
            self.addresses.append(
                AddressObject(
                    id=element_id,
                    name=name,
                    vendor_extensions=extensions,
                    **_address_fields(literal),
                )
            )
        else:
            element_id = make_id("address_group", f"{self.context_id}/unresolved", name)
            self.address_groups.append(
                AddressGroup(
                    id=element_id,
                    name=name,
                    dynamic_filter=f"unresolved:{name}",
                    vendor_extensions={EXT_UNRESOLVED: True},
                )
            )
            self.state.issue(
                Severity.WARNING,
                "address.unresolved",
                f"« {name} » n'est pas défini dans la configuration (liste externe, région ou "
                "objet absent) : il est traité comme un ensemble opaque.",
                element_id,
            )
        self.implicit_addresses[name] = element_id
        return element_id

    def service_ref(self, name: str, names: Namespace | None = None) -> str:
        """Identifiant désigné par un nom de service ; un nom inconnu est bloquant."""
        found = (names or self.service_names).get(name)
        if found is not None:
            return found
        element_id = make_id("service_group", f"{self.context_id}/unresolved", name)
        if all(group.id != element_id for group in self.service_groups):
            self.service_groups.append(
                ServiceGroup(id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True})
            )
            self.state.issue(
                Severity.BLOCKING,
                "service.unresolved",
                f"Service « {name} » introuvable : la règle ne peut pas être évaluée fidèlement.",
                element_id,
            )
        return element_id

    def application_ref(self, name: str) -> str:
        """Identifiant d'une application PAN-OS (prédéfinie ou non), créée à la demande."""
        if name not in self.applications:
            self.applications[name] = Application(
                id=make_id("application", self.context_id, name),
                name=name,
                vendor_app_id=name,
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.applications[name].id

    def user_ref(self, name: str) -> str:
        """Identifiant d'une identité (utilisateur ou groupe) citée dans une règle."""
        if name not in self.user_groups:
            self.user_groups[name] = UserGroup(
                id=make_id("user_group", self.context_id, name),
                name=name,
                members=(name,),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.user_groups[name].id

    def profile_ref(self, profile_type: str, name: str) -> str:
        """Identifiant d'un profil de sécurité (ou groupe de profils) cité dans une règle."""
        key = f"{profile_type}:{name}"
        if key not in self.profiles:
            self.profiles[key] = SecurityProfileRef(
                id=make_id("profile", self.context_id, key),
                name=name,
                profile_type=profile_type,
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.profiles[key].id

    def zone_ref(self, name: str) -> str:
        """Identifiant d'une zone ; une zone inconnue est créée, marquée et signalée."""
        if name not in self.zone_names:
            element_id = make_id("zone", self.context_id, name)
            self.zones.append(
                Zone(id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True})
            )
            self.zone_names[name] = element_id
            self.state.issue(
                Severity.WARNING,
                "zone.unresolved",
                f"Zone « {name} » citée mais non définie dans le vsys.",
                element_id,
            )
        return self.zone_names[name]

    def build(self) -> Context:
        """Contexte NIR validé."""
        return Context(
            id=self.context_id,
            name=self.name,
            kind=self.kind,
            vendor_extensions=self.extensions,
            interfaces=tuple(self.interfaces),
            zones=tuple(self.zones),
            routes=tuple(self.routes),
            addresses=tuple(self.addresses),
            address_groups=tuple(self.address_groups),
            services=tuple(self.services),
            service_groups=tuple(self.service_groups),
            applications=tuple(self.applications.values()),
            schedules=tuple(self.schedules),
            user_groups=tuple(self.user_groups.values()),
            security_profiles=tuple(self.profiles.values()),
            rulebases=tuple(self.rulebases),
            nat_rulebases=tuple(self.nat_rulebases),
            admin_access=self.admin_access,
            unparsed=tuple(self.unparsed),
        )
