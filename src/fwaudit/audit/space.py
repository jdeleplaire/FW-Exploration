"""Trafic couvert par une règle, dimension par dimension, et inclusion à trois valeurs.

Chaque dimension (zones, adresses, utilisateurs, applications, services, catégories d'URL, plage
horaire, état du poste) répond à « tout ce que couvre la règle B est-il couvert par A ? » : oui,
non, ou indéterminé quand la configuration ne suffit pas à conclure (nom de domaine, liste externe,
groupe dynamique, appartenance à un groupe d'utilisateurs, ports par défaut d'une application…).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from fwaudit.audit.truth import Truth, every
from fwaudit.model.addresses import IPV4_UNIVERSE, IPV6_UNIVERSE, AddressSet
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import Application, ApplicationKind, RefList
from fwaudit.model.policy import RuleType, SecurityRule
from fwaudit.model.services import ANY_SERVICE, ServiceSet

ANY: Final = "any"
Ids = frozenset[str] | None
"""Ensemble d'identifiants ; ``None`` pour « any »."""
#: Au-delà, un nom de domaine ne peut pas couvrir à lui seul les adresses manquantes.
FQDN_MAX_ADDRESSES: Final = 1024
FQDN: Final = "fqdn:"
#: Zones qu'aucune règle ne cite, pour raisonner sur « any ».
_OTHER_ZONES: Final = ("\x00autre-1", "\x00autre-2")
_MAX_ZONE_PAIRS: Final = 250_000
_UNIVERSE: Final = AddressSet(IPV4_UNIVERSE, IPV6_UNIVERSE)


def ids_of(refs: RefList) -> Ids:
    """Identifiants d'une liste de références ; ``None`` pour « any »."""
    return None if refs == ANY else frozenset(refs)


# --- Adresses -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AddressSide:
    """Adresses source ou destination d'une règle.

    Attributes:
        value: adresses citées, avant négation.
        negated: la règle couvre tout sauf ``value``.
    """

    value: AddressSet
    negated: bool = False

    @property
    def is_any(self) -> bool:
        """Vrai si toute adresse est couverte."""
        return self.value.is_any and not self.negated

    @property
    def exact(self) -> AddressSet | None:
        """Adresses réellement couvertes ; ``None`` si une partie est inconnue."""
        if self.value.opaque or not self.value:
            return None
        return _UNIVERSE.difference(self.value) if self.negated else self.value


def _without_names(value: AddressSet) -> AddressSet:
    """Partie IP d'un ensemble, seule comparable avec certitude."""
    return AddressSet(value.v4, value.v6)


def _could_cover(missing: AddressSet, opaque: frozenset[str]) -> Truth:
    """Des éléments au contenu inconnu pourraient-ils couvrir ``missing`` ? Faux ou indéterminé."""
    if not opaque:
        return False
    if all(name.startswith(FQDN) for name in opaque):
        size = missing.v4.cardinality + missing.v6.cardinality
        return False if size > FQDN_MAX_ADDRESSES * len(opaque) else None
    return None


def _included(inner: AddressSet, outer: AddressSet) -> Truth:
    """``inner ⊆ outer`` pour des adresses sans négation."""
    if outer.is_any:
        return True
    if inner.is_any:
        return False  # ni un nom ni une liste ne vaut « any »
    if inner.issubset(outer):
        return True
    missing = _without_names(inner).difference(_without_names(outer))
    if missing and _could_cover(missing, outer.opaque) is False:
        return False
    return None


def _disjoint(left: AddressSet, right: AddressSet) -> Truth:
    """Aucune adresse commune ?"""
    if left.overlaps(right):
        return False
    return None if left.opaque or right.opaque else True


def _jointly_everything(left: AddressSet, right: AddressSet) -> Truth:
    """Les deux ensembles réunis couvrent-ils toute adresse ?"""
    missing = _UNIVERSE.difference(_without_names(left.union(right)))
    if not missing:
        return True
    return _could_cover(missing, left.opaque | right.opaque)


def addresses_covered(inner: AddressSide, outer: AddressSide) -> Truth:
    """Les adresses de ``inner`` sont-elles toutes couvertes par ``outer`` ?"""
    if outer.is_any or inner == outer:
        return True
    if not inner.value:
        return None  # groupe vide ou non résolu : contenu inconnu
    if inner.negated:
        if outer.negated:
            return _included(outer.value, inner.value)
        return _jointly_everything(inner.value, outer.value)
    compared = _disjoint if outer.negated else _included
    return compared(inner.value, outer.value)


# --- Services -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ServiceSide:
    """Services d'une règle.

    Attributes:
        value: services connus.
        application_default: ports par défaut des applications, inconnus.
        unresolved: services cités mais introuvables, ou groupes vides.
    """

    value: ServiceSet
    application_default: bool = False
    unresolved: frozenset[str] = frozenset()

    @property
    def is_any(self) -> bool:
        """Vrai si tout service est couvert."""
        return not self.application_default and ANY_SERVICE.issubset(self.value)

    @property
    def exact(self) -> ServiceSet | None:
        """Services couverts ; ``None`` si une partie est inconnue."""
        return None if self.application_default or self.unresolved else self.value


def services_covered(inner: ServiceSide, outer: ServiceSide) -> Truth:
    """Les services de ``inner`` sont-ils tous couverts par ``outer`` ?

    Deux règles en « application-default » se départagent par leurs applications.
    """
    if outer.is_any or inner == outer:
        return True
    if inner.application_default or outer.application_default:
        return None
    if inner.value.issubset(outer.value):
        return True if inner.unresolved <= outer.unresolved else None
    return None if outer.unresolved else False


# --- Applications ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ApplicationSide:
    """Applications d'une règle, groupes développés.

    Attributes:
        names: applications nommées ; ``None`` pour « any ».
        opaque: filtres et groupes au contenu inconnu.
    """

    names: Ids
    opaque: frozenset[str] = frozenset()


def _may_contain(outer: frozenset[str], name: str) -> bool:
    """Une application citée peut en contenir d'autres, nommées « parent-fonction »."""
    parts = name.split("-")
    return any("-".join(parts[:end]) in outer for end in range(1, len(parts)))


def applications_covered(inner: ApplicationSide, outer: ApplicationSide) -> Truth:
    """Les applications de ``inner`` sont-elles toutes couvertes par ``outer`` ?"""
    if outer.names is None:
        return True
    if inner.names is None:
        return False
    missing = inner.names - outer.names
    if not missing and inner.opaque <= outer.opaque:
        return True
    if outer.opaque or all(_may_contain(outer.names, name) for name in missing):
        return None
    return False


# --- Zones --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ZoneSide:
    """Couples de zones d'une règle.

    Attributes:
        sources: zones source ; ``None`` pour « any ».
        destinations: zones destination ; ``None`` pour « any ».
        scope: trafic intra-zone, inter-zones ou les deux.
    """

    sources: Ids
    destinations: Ids
    scope: RuleType

    def matches(self, source: str, destination: str) -> bool:
        """Vrai si la règle s'applique à ce couple de zones."""
        if self.scope is RuleType.INTRAZONE:
            return source == destination and (self.sources is None or source in self.sources)
        if self.scope is RuleType.INTERZONE and source == destination:
            return False
        return (self.sources is None or source in self.sources) and (
            self.destinations is None or destination in self.destinations
        )


def _wider(outer: Ids, inner: Ids) -> bool:
    return outer is None or (inner is not None and inner <= outer)


def zones_covered(inner: ZoneSide, outer: ZoneSide) -> Truth:
    """Les couples de zones de ``inner`` sont-ils tous couverts par ``outer`` ?"""
    if (
        outer.scope in {RuleType.UNIVERSAL, inner.scope}
        and inner.scope is not RuleType.INTRAZONE
        and _wider(outer.sources, inner.sources)
        and _wider(outer.destinations, inner.destinations)
    ):
        return True
    cited = [s for s in (inner.sources, inner.destinations, outer.sources, outer.destinations) if s]
    domain = frozenset(_OTHER_ZONES).union(*cited)
    sources = domain if inner.sources is None else inner.sources
    destinations = domain if inner.destinations is None else inner.destinations
    if inner.scope is RuleType.INTRAZONE:
        pairs = [(zone, zone) for zone in sources]
    elif len(sources) * len(destinations) > _MAX_ZONE_PAIRS:
        return None
    else:
        pairs = [(a, b) for a in sources for b in destinations if inner.matches(a, b)]
    if not pairs:
        return None  # règle qui ne correspond à aucun couple de zones
    return all(outer.matches(a, b) for a, b in pairs)


# --- Autres critères ----------------------------------------------------------------------------


def members_covered(inner: Ids, outer: Ids) -> Truth:
    """Critères dont l'appartenance n'est pas connue (utilisateurs, catégories d'URL).

    Deux groupes différents peuvent se recouvrir : sans inclusion des noms, le doute demeure.
    """
    if outer is None:
        return True
    if inner is None:
        return False
    return True if inner <= outer else None


def _optional_covered(inner: frozenset[str], outer: frozenset[str]) -> Truth:
    """Critère facultatif (état du poste) : vide, il ne restreint rien."""
    return members_covered(inner or None, outer or None)


def _schedule_covered(inner: str | None, outer: str | None) -> Truth:
    if outer is None or inner == outer:
        return True
    return False if inner is None else None


@dataclass(frozen=True, slots=True, eq=False)
class RuleSpace:
    """Trafic couvert par une règle.

    Attributes:
        rule: règle.
        zones: couples de zones.
        sources: adresses source.
        destinations: adresses destination.
        services: services.
        applications: applications.
        users: utilisateurs ; ``None`` pour « any ».
        url_categories: catégories d'URL ; ``None`` pour « any ».
    """

    rule: SecurityRule
    zones: ZoneSide
    sources: AddressSide
    destinations: AddressSide
    services: ServiceSide
    applications: ApplicationSide
    users: Ids
    url_categories: Ids


#: Dimensions comparées, des moins aux plus coûteuses ; le nom apparaît dans les preuves.
DIMENSIONS: Mapping[str, Callable[[RuleSpace, RuleSpace], Truth]] = {
    "plage horaire": lambda i, o: _schedule_covered(i.rule.schedule_id, o.rule.schedule_id),
    "état du poste": lambda i, o: every(
        _optional_covered(frozenset(a), frozenset(b))
        for a, b in (
            (i.rule.source_hip, o.rule.source_hip),
            (i.rule.destination_hip, o.rule.destination_hip),
        )
    ),
    "catégories d'URL": lambda i, o: members_covered(i.url_categories, o.url_categories),
    "utilisateurs": lambda i, o: members_covered(i.users, o.users),
    "zones": lambda i, o: zones_covered(i.zones, o.zones),
    "applications": lambda i, o: applications_covered(i.applications, o.applications),
    "services": lambda i, o: services_covered(i.services, o.services),
    "sources": lambda i, o: addresses_covered(i.sources, o.sources),
    "destinations": lambda i, o: addresses_covered(i.destinations, o.destinations),
}
#: Doute propre à la règle masquante : un critère non interprété peut la restreindre.
UNMODELED: Final = "élément non interprété"


@dataclass
class SpaceBuilder:
    """Calcule l'espace des règles d'un contexte ; une liste n'est résolue qu'une fois.

    Attributes:
        index: index du contexte.
    """

    index: ContextIndex
    _spaces: dict[str, RuleSpace] = field(default_factory=dict)
    _addresses: dict[RefList, AddressSet] = field(default_factory=dict)
    _services: dict[tuple[RefList, bool], ServiceSide] = field(default_factory=dict)
    _applications: dict[RefList, ApplicationSide] = field(default_factory=dict)
    _by_id: dict[str, Application] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Indexe les applications du contexte."""
        self._by_id = {a.id: a for a in self.index.context.applications}

    def space(self, rule: SecurityRule) -> RuleSpace:
        """Espace d'une règle."""
        if rule.id not in self._spaces:
            self._spaces[rule.id] = RuleSpace(
                rule,
                ZoneSide(ids_of(rule.source_zones), ids_of(rule.destination_zones), rule.rule_type),
                AddressSide(self._address_set(rule.sources), rule.negate_source),
                AddressSide(self._address_set(rule.destinations), rule.negate_destination),
                self._service_side(rule),
                self._application_side(rule.applications),
                ids_of(rule.users),
                ids_of(rule.url_categories),
            )
        return self._spaces[rule.id]

    def _address_set(self, refs: RefList) -> AddressSet:
        if refs not in self._addresses:
            self._addresses[refs] = self.index.resolve_addresses(refs)
        return self._addresses[refs]

    def _service_side(self, rule: SecurityRule) -> ServiceSide:
        key = (rule.services, rule.application_default)
        if key not in self._services:
            self._services[key] = ServiceSide(
                self.index.resolve_services(rule.services),
                rule.application_default,
                self.index.empty_services(rule.services),
            )
        return self._services[key]

    def _application_side(self, refs: RefList) -> ApplicationSide:
        if refs not in self._applications:
            self._applications[refs] = self._expand(refs)
        return self._applications[refs]

    def _expand(self, refs: RefList) -> ApplicationSide:
        """Développe les groupes ; filtres et groupes vides restent inconnus."""
        if refs == ANY:
            return ApplicationSide(None)
        names: set[str] = set()
        opaque: set[str] = set()
        pending, seen = list(refs), set(refs)
        while pending:
            application = self._by_id[pending.pop()]
            if application.kind is ApplicationKind.FILTER:
                opaque.add(application.id)
            elif application.kind is not ApplicationKind.GROUP:
                names.add(application.name)
            elif not application.member_ids:
                opaque.add(application.id)
            pending.extend(m for m in application.member_ids if m not in seen)
            seen.update(application.member_ids)
        return ApplicationSide(frozenset(names), frozenset(opaque))
