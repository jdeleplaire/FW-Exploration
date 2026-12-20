"""État d'analyse FortiOS : rapport, tables de noms et construction des contextes NIR (ADR-0016).

Un contexte NIR correspond à un VDOM (un seul, ``root``, hors mode multi-VDOM). Les tables de
noms suivent celles de FortiOS : adresses IPv4 et IPv6 séparées, adresses, groupes, IP
virtuelles et pools dans des tables distinctes, services et groupes de services dans une même
table.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import JsonValue

from fwaudit.model.base import SourceRef, make_id
from fwaudit.model.objects import (
    AddressGroup,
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
from fwaudit.vendors.fortinet import (
    ALL,
    ALL_DAYS,
    ALL_SERVICE,
    ALWAYS,
    EXT_ANY_SERVICES,
    EXT_FAMILY,
    EXT_IMPLICIT,
    EXT_SCHEDULE,
    EXT_SETTINGS,
    EXT_UNRESOLVED,
    FAMILY_IPV6,
)
from fwaudit.vendors.fortinet_cli import Node


@dataclass
class ParseState:
    """État partagé d'une analyse.

    Attributes:
        filename: nom du fichier importé.
        fingerprint_key: clé d'empreinte des secrets.
        issues: points relevés.
    """

    filename: str
    fingerprint_key: bytes
    issues: list[ConversionIssue] = field(default_factory=list)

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

    def source(self, node: Node) -> SourceRef:
        """Référence d'origine d'un bloc (lignes d'ouverture et de fermeture)."""
        return SourceRef(
            file=self.filename,
            line_start=node.line_start or None,
            line_end=node.line_end or node.line_start or None,
        )


def with_extras(node: Node, extensions: dict[str, JsonValue] | None = None) -> dict[str, JsonValue]:
    """Extensions d'un élément, complétées des réglages non lus de son entrée."""
    result: dict[str, JsonValue] = dict(extensions or {})
    extras = node.extras()
    if extras:
        result[EXT_SETTINGS] = extras
    return result


@dataclass
class ContextBuilder:
    """Accumulateur des éléments d'un contexte (VDOM) avant validation.

    Attributes:
        context_id: identifiant du contexte.
        name: nom du VDOM.
        state: état d'analyse.
        extensions: extensions du contexte.
    """

    context_id: str
    name: str
    state: ParseState
    extensions: dict[str, JsonValue] = field(default_factory=dict)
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
    addresses_v4: dict[str, str] = field(default_factory=dict)
    addresses_v6: dict[str, str] = field(default_factory=dict)
    service_names: dict[str, str] = field(default_factory=dict)
    schedule_names: dict[str, str] = field(default_factory=dict)
    zone_names: dict[str, str] = field(default_factory=dict)
    pool_names: dict[str, str] = field(default_factory=dict)
    interface_names: dict[str, str] = field(default_factory=dict)
    all_services: set[str] = field(default_factory=set)
    any_services: dict[str, JsonValue] = field(default_factory=dict)

    def scoped(self, suffix: str) -> str:
        """Portée d'identifiants propre à une table de noms du contexte."""
        return f"{self.context_id}/{suffix}" if suffix else self.context_id

    # --- Références ----------------------------------------------------------------------------

    def covers_all(self, name: str, ipv6: bool = False) -> bool:
        """Vrai si ``name`` est l'adresse prédéfinie ``all`` couvrant toute la famille.

        Un ``all`` absent du fichier désigne l'objet prédéfini de FortiOS ; un ``all`` redéfini
        sur une autre valeur reste une référence ordinaire.
        """
        if name != ALL:
            return False
        found = (self.addresses_v6 if ipv6 else self.addresses_v4).get(name)
        if found is None:
            return True
        universe = "::/0" if ipv6 else "0.0.0.0/0"
        return any(a.id == found and a.value == universe for a in self.addresses)

    def is_always(self, name: str) -> bool:
        """Vrai si ``name`` est la plage prédéfinie ``always`` (tous les jours, 00:00 à 00:00)."""
        if name != ALWAYS:
            return False
        found = self.schedule_names.get(name)
        if found is None:
            return True
        schedule = next((s for s in self.schedules if s.id == found), None)
        definition = schedule.vendor_extensions.get(EXT_SCHEDULE) if schedule else None
        if not isinstance(definition, dict) or definition.get("type") != "recurring":
            return False
        days = definition.get("day")
        return (
            isinstance(days, list)
            and set(days) == ALL_DAYS
            and definition.get("start") == definition.get("end") == "00:00"
        )

    def address_ref(self, name: str, ipv6: bool = False) -> str:
        """Identifiant désigné par un nom d'adresse ; un nom inconnu devient un ensemble opaque."""
        table = self.addresses_v6 if ipv6 else self.addresses_v4
        found = table.get(name)
        if found is not None:
            return found
        scope = self.scoped("unresolved6" if ipv6 else "unresolved")
        family: dict[str, JsonValue] = {EXT_FAMILY: FAMILY_IPV6} if ipv6 else {}
        element_id = make_id("address_group", scope, name)
        self.address_groups.append(
            AddressGroup(
                id=element_id,
                name=name,
                dynamic_filter=f"unresolved:{name}",
                vendor_extensions={EXT_UNRESOLVED: True, **family},
            )
        )
        self.state.issue(
            Severity.WARNING,
            "address.unresolved",
            f"« {name} » n'est pas défini dans le VDOM (objet absent ou d'un type non pris en "
            "charge) : il est traité comme un ensemble opaque.",
            element_id,
        )
        table[name] = element_id
        return element_id

    def is_any_service(self, name: str) -> bool:
        """Vrai si ``name`` désigne un service « tout protocole » (``ALL`` prédéfini compris)."""
        return name in self.all_services or (name == ALL_SERVICE and name not in self.service_names)

    def service_ref(self, name: str) -> str:
        """Identifiant désigné par un nom de service ; un nom inconnu est bloquant."""
        found = self.service_names.get(name)
        if found is not None:
            return found
        element_id = make_id("service_group", self.scoped("unresolved"), name)
        self.service_groups.append(
            ServiceGroup(id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True})
        )
        self.state.issue(
            Severity.BLOCKING,
            "service.unresolved",
            f"Service « {name} » introuvable : la règle ne peut pas être évaluée fidèlement.",
            element_id,
        )
        self.service_names[name] = element_id
        return element_id

    def zone_ref(self, name: str) -> str:
        """Identifiant d'une zone (ou interface) ; un nom inconnu est créé, marqué et signalé."""
        if name not in self.zone_names:
            element_id = make_id("zone", self.context_id, name)
            self.zones.append(
                Zone(id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True})
            )
            self.zone_names[name] = element_id
            self.state.issue(
                Severity.WARNING,
                "zone.unresolved",
                f"Interface ou zone « {name} » citée mais non définie dans le VDOM.",
                element_id,
            )
        return self.zone_names[name]

    def user_ref(self, name: str) -> str:
        """Identifiant d'un utilisateur ou groupe cité dans une politique."""
        if name not in self.user_groups:
            self.user_groups[name] = UserGroup(
                id=make_id("user_group", self.context_id, name),
                name=name,
                members=(name,),
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.user_groups[name].id

    def application_ref(self, name: str) -> str:
        """Identifiant d'une application (identifiant FortiGuard) citée dans une politique."""
        if name not in self.applications:
            self.applications[name] = Application(
                id=make_id("application", self.context_id, name),
                name=name,
                vendor_app_id=name,
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.applications[name].id

    def profile_ref(self, profile_type: str, name: str) -> str:
        """Identifiant d'un profil de sécurité cité dans une politique."""
        key = f"{profile_type}:{name}"
        if key not in self.profiles:
            self.profiles[key] = SecurityProfileRef(
                id=make_id("profile", self.context_id, key),
                name=name,
                profile_type=profile_type,
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.profiles[key].id

    def build(self) -> Context:
        """Contexte NIR validé."""
        extensions = dict(self.extensions)
        extensions[EXT_ANY_SERVICES] = dict(self.any_services)
        return Context(
            id=self.context_id,
            name=self.name,
            kind="vdom",
            vendor_extensions=extensions,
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
