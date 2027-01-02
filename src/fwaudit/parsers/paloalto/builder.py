"""État d'analyse PAN-OS : rapport, résolution des noms et construction des contextes NIR.

Un contexte NIR correspond à un vsys. Les objets de ``<shared>`` sont recopiés dans chaque
contexte (identifiants propres au contexte, extension ``paloalto.scope = shared``) : chaque
contexte reste autonome et vérifiable seul, et le renderer ne les écrit qu'une fois.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import NirElement, Origin, OriginLevel, SourceRef, make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    ExternalList,
    Interface,
    LogProfile,
    Schedule,
    SecurityProfileRef,
    ServiceGroup,
    ServiceObject,
    UrlCategory,
    UrlCategoryKind,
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
from fwaudit.model.system import (
    ConfigSection,
    CryptoProfile,
    HighAvailability,
    IkeGateway,
    RoutingProtocol,
    VpnTunnel,
)
from fwaudit.parsers.paloalto import provenance
from fwaudit.parsers.paloalto.walker import Walker, path_steps
from fwaudit.vendors.paloalto import (
    EXT_IMPLICIT,
    EXT_LITERAL,
    EXT_SCOPE,
    EXT_UNRESOLVED,
    EXT_VALUE,
    PREDEFINED_LIST_PREFIX,
    PREDEFINED_PROFILES,
    PROFILE_GROUP,
    SHARED,
    SPACE_APPLICATION,
    SPACE_EXTERNAL,
    SPACE_LOG,
    SPACE_PROFILE,
    SPACE_URL,
)


@dataclass(frozen=True, slots=True)
class LocalFile:
    """Fichier d'un pare-feu lu en complément d'un export Panorama.

    Attributes:
        root: racine de sa configuration.
        filename: nom du fichier.
    """

    root: Element
    filename: str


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
        declared: provenance déclarée par les attributs d'une configuration fusionnée.
        managed: le fichier est un export Panorama.
        local: configuration propre d'un pare-feu, superposée aux templates.
    """

    walker: Walker
    filename: str
    fingerprint_key: bytes
    issues: list[ConversionIssue] = field(default_factory=list)
    origins: dict[Element, Element] = field(default_factory=dict)
    declared: dict[Element, Origin] = field(default_factory=dict)
    managed: bool = False
    local: LocalFile | None = None

    def _is_local(self, origin: Element) -> bool:
        """Vrai si le nœud d'origine vient du fichier propre au pare-feu."""
        return self.local is not None and origin.getroottree().getroot() is self.local.root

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

    @property
    def layered(self) -> bool:
        """Vrai si des valeurs d'un même élément peuvent venir de niveaux différents."""
        return bool(self.origins or self.declared)

    def provenance(self, element: Element) -> Origin:
        """Niveau de configuration qui définit ``element``."""
        element = self.origin(element)
        node: Element | None = element if self.declared else None
        while node is not None:
            found = self.declared.get(node)
            if found is not None:
                return found
            node = node.getparent()
        managed = self.managed and not self._is_local(element)
        return provenance.from_path(path_steps(element), managed=managed)

    def value_origins(
        self, parent: Element, paths: dict[str, str], owner: Origin | None
    ) -> dict[str, Origin]:
        """Provenance des valeurs ``paths`` (champ → chemin) qui diffère de celle de ``owner``."""
        if owner is not None and not self.layered:
            return {}
        found: dict[str, Origin] = {}
        for name, path in paths.items():
            node = parent.find(path)
            origin = self.provenance(node) if node is not None else None
            if origin is not None and origin != owner:
                found[name] = origin
        return found

    def source(self, element: Element) -> SourceRef:
        """Référence d'origine de ``element`` (ligne et chemin lisible)."""
        element = self.origin(element)
        steps = path_steps(element)
        xpath = "/" + "/".join(f"{t}[@name='{n}']" if n is not None else t for t, n in steps)
        line = element.sourceline
        return SourceRef(
            file=self.local.filename if self.local and self._is_local(element) else self.filename,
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


#: Code de pays ISO à deux lettres, accepté par PAN-OS comme adresse (région).
_COUNTRY: Final = re.compile(r"^[A-Z]{2}$")


def _origins(*lists: Sequence[NirElement]) -> dict[str, Origin | None]:
    """Provenance de chaque élément, par identifiant."""
    return {element.id: element.origin for elements in lists for element in elements}


def _marked[E: NirElement](
    elements: list[E],
    names: Namespace,
    origins: dict[str, Origin | None],
    key: Callable[[E], str] = lambda element: element.name,
) -> list[E]:
    """Éléments, ceux que ``names`` ne désigne plus portant la provenance de leur remplaçant."""
    result: list[E] = []
    for element in elements:
        effective = names.get(key(element))
        winner = origins.get(effective) if effective not in {None, element.id} else None
        if winner is not None and element.origin is not None:
            element = element.model_copy(update={"overridden_by": winner})  # noqa: PLW2901
        result.append(element)
    return result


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
    defined_applications: list[Application] = field(default_factory=list)
    defined_profiles: list[SecurityProfileRef] = field(default_factory=list)
    defined_urls: list[UrlCategory] = field(default_factory=list)
    url_categories: dict[str, UrlCategory] = field(default_factory=dict)
    external_lists: list[ExternalList] = field(default_factory=list)
    log_profiles: list[LogProfile] = field(default_factory=list)
    high_availability: HighAvailability | None = None
    crypto_profiles: list[CryptoProfile] = field(default_factory=list)
    ike_gateways: list[IkeGateway] = field(default_factory=list)
    vpn_tunnels: list[VpnTunnel] = field(default_factory=list)
    routing_protocols: list[RoutingProtocol] = field(default_factory=list)
    sections: list[ConfigSection] = field(default_factory=list)
    spaces: dict[str, Namespace] = field(default_factory=dict)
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

        Un nom inconnu qui est une adresse en clair devient un objet littéral ; une liste externe
        ou un pays, un groupe opaque ; sinon un groupe opaque « non résolu », signalé au rapport.
        """
        found = (names or self.address_names).get(name)
        if found is not None:
            return found
        if name in self.implicit_addresses:
            return self.implicit_addresses[name]
        literal = literal_address(name)
        known = self._known_opaque(name)
        if known is not None:
            element_id = make_id("address_group", f"{self.context_id}/opaque", name)
            self.address_groups.append(
                AddressGroup(
                    id=element_id,
                    name=name,
                    dynamic_filter=known,
                    vendor_extensions={EXT_IMPLICIT: True},
                )
            )
        elif literal is not None:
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
                f"« {name} » n'est pas défini dans la configuration : il est traité comme un "
                "ensemble opaque.",
                element_id,
            )
        self.implicit_addresses[name] = element_id
        return element_id

    def _defined(self, space: str, key: str) -> str | None:
        """Identifiant de ``key`` s'il est défini dans l'espace de noms ``space``."""
        names = self.spaces.get(space)
        return names.get(key) if names is not None else None

    def _known_opaque(self, name: str) -> str | None:
        """Définition opaque d'une liste externe ou d'un pays, au contenu absent du fichier."""
        if self._defined(SPACE_EXTERNAL, name) or name.startswith(PREDEFINED_LIST_PREFIX):
            return f"external:{name}"
        return f"region:{name}" if _COUNTRY.match(name) else None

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
        """Identifiant d'une application : définie, ou supposée du catalogue Palo Alto."""
        found = self._defined(SPACE_APPLICATION, name)
        if found is not None:
            return found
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
        found = self._defined(SPACE_PROFILE, key)
        if found is not None:
            return found
        if key not in self.profiles:
            known = profile_type != PROFILE_GROUP and name in PREDEFINED_PROFILES
            self.profiles[key] = SecurityProfileRef(
                id=make_id("profile", self.context_id, key),
                name=name,
                profile_type=profile_type,
                origin=Origin(level=OriginLevel.PREDEFINED) if known else None,
                vendor_extensions={EXT_IMPLICIT if known else EXT_UNRESOLVED: True},
            )
            if not known:
                self.state.issue(
                    Severity.WARNING,
                    "profile.unresolved",
                    f"Profil « {name} » ({profile_type}) cité mais non défini dans la "
                    "configuration : contenu inconnu.",
                    self.profiles[key].id,
                )
        return self.profiles[key].id

    def url_ref(self, name: str) -> str:
        """Identifiant d'une catégorie d'URL : liste définie, liste externe ou catalogue."""
        found = self._defined(SPACE_URL, name)
        if found is not None:
            return found
        if name not in self.url_categories:
            external = self._defined(SPACE_EXTERNAL, name) is not None
            self.url_categories[name] = UrlCategory(
                id=make_id("url", f"{self.context_id}/implicit", name),
                name=name,
                kind=UrlCategoryKind.EXTERNAL_LIST if external else UrlCategoryKind.CATALOG,
                vendor_extensions={EXT_IMPLICIT: True},
            )
        return self.url_categories[name].id

    def log_profile_ref(self, name: str) -> str:
        """Identifiant d'un profil de transfert des logs ; un nom inconnu est signalé."""
        found = self._defined(SPACE_LOG, name)
        if found is not None:
            return found
        element_id = make_id("log", f"{self.context_id}/unresolved", name)
        if all(profile.id != element_id for profile in self.log_profiles):
            self.log_profiles.append(
                LogProfile(id=element_id, name=name, vendor_extensions={EXT_UNRESOLVED: True})
            )
            self.state.issue(
                Severity.WARNING,
                "log-profile.unresolved",
                f"Profil de transfert des logs « {name} » cité mais non défini.",
                element_id,
            )
        return element_id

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

    def _report_assumed(self) -> None:
        """Signale les noms supposés du catalogue du constructeur, invérifiable hors ligne."""
        urls = [u.name for u in self.url_categories.values() if u.kind is UrlCategoryKind.CATALOG]
        for feature, label, names in (
            ("application.assumed", "application(s)", list(self.applications)),
            ("url-category.assumed", "catégorie(s) d'URL", urls),
        ):
            if names:
                self.state.issue(
                    Severity.INFO,
                    feature,
                    f"{self.name} : {len(names)} {label} absente(s) de la configuration, "
                    "supposée(s) du catalogue Palo Alto.",
                )

    def _mark_overridden(self) -> None:
        """Marque les objets remplacés par un objet de même nom d'un autre niveau.

        Un objet et un groupe partagent le même espace de noms.
        """
        names, origins = self.address_names, _origins(self.addresses, self.address_groups)
        self.addresses = _marked(self.addresses, names, origins)
        self.address_groups = _marked(self.address_groups, names, origins)
        names, origins = self.service_names, _origins(self.services, self.service_groups)
        self.services = _marked(self.services, names, origins)
        self.service_groups = _marked(self.service_groups, names, origins)
        self.schedules = _marked(self.schedules, self.schedule_names, _origins(self.schedules))
        applications = self.spaces.get(SPACE_APPLICATION, Namespace())
        origins = _origins(self.defined_applications)
        self.defined_applications = _marked(self.defined_applications, applications, origins)
        urls = self.spaces.get(SPACE_URL, Namespace())
        self.defined_urls = _marked(self.defined_urls, urls, _origins(self.defined_urls))
        profiles = self.spaces.get(SPACE_PROFILE, Namespace())
        self.defined_profiles = _marked(
            self.defined_profiles,
            profiles,
            _origins(self.defined_profiles),
            lambda profile: f"{profile.profile_type}:{profile.name}",
        )

    def build(self) -> Context:
        """Contexte NIR validé."""
        self._report_assumed()
        self._mark_overridden()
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
            applications=(*self.defined_applications, *self.applications.values()),
            schedules=tuple(self.schedules),
            user_groups=tuple(self.user_groups.values()),
            security_profiles=(*self.defined_profiles, *self.profiles.values()),
            url_categories=(*self.defined_urls, *self.url_categories.values()),
            external_lists=tuple(self.external_lists),
            log_profiles=tuple(self.log_profiles),
            rulebases=tuple(self.rulebases),
            nat_rulebases=tuple(self.nat_rulebases),
            admin_access=self.admin_access,
            high_availability=self.high_availability,
            crypto_profiles=tuple(self.crypto_profiles),
            ike_gateways=tuple(self.ike_gateways),
            vpn_tunnels=tuple(self.vpn_tunnels),
            routing_protocols=tuple(self.routing_protocols),
            sections=tuple(self.sections),
            unparsed=tuple(self.unparsed),
        )
