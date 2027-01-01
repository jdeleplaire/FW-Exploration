"""Faits calculés à partir du NIR, sur lesquels portent les conditions des règles.

Chaque **sujet** (règle de sécurité, base de règles, accès d'administration…) expose un
catalogue fixe de faits typés (:data:`CATALOG`). Le chargeur refuse une règle qui cite un fait
inconnu ou un opérateur incompatible avec le type du fait : une faute de frappe dans un pack ne
passe jamais inaperçue.

Les faits sont **prudents** : quand une sémantique n'est pas connue avec certitude (services
approchés comme ``application-default``, base trop grande pour l'analyse de masquage), le fait
vaut ``None`` et aucune comparaison ne le retient. Mieux vaut un constat manqué, signalé dans la
couverture du rapport, qu'un constat faux.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from fwaudit.audit import vendor_hints
from fwaudit.audit.rules import Subject
from fwaudit.model.addresses import IPV4_UNIVERSE, AddressSet
from fwaudit.model.base import NirElement
from fwaudit.model.document import NirDocument
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressGroup, AddressObject, RefList, ServiceGroup, ServiceObject
from fwaudit.model.policy import (
    Action,
    AdminAccess,
    Context,
    Device,
    MatchScope,
    NatRule,
    Rulebase,
    RuleType,
    SecurityRule,
    Stage,
)
from fwaudit.model.services import ANY_SERVICE, ServiceSet

# Au-delà, l'analyse de masquage (quadratique) est abandonnée pour la base concernée.
MAX_SHADOW_RULES = 3000
ANY = "any"


class FactType(StrEnum):
    """Type d'un fait, qui détermine les opérateurs permis."""

    BOOL = "bool"
    INT = "int"
    STR = "str"
    STRS = "strs"
    SERVICES = "services"
    EXTENSIONS = "extensions"


OPERATORS: Mapping[FactType, frozenset[str]] = {
    FactType.BOOL: frozenset({"is", "empty"}),
    FactType.INT: frozenset({"eq", "ne", "lt", "le", "gt", "ge", "empty"}),
    FactType.STR: frozenset({"eq", "ne", "in", "not_in", "empty"}),
    FactType.STRS: frozenset({"contains", "not_contains", "contains_any", "empty"}),
    FactType.SERVICES: frozenset({"overlaps", "empty"}),
    FactType.EXTENSIONS: frozenset({"has_key"}),
}

FactValue = bool | int | str | tuple[str, ...] | ServiceSet | Mapping[str, object] | None

_COMMON = {"name": FactType.STR, "extensions": FactType.EXTENSIONS, "tags": FactType.STRS}
_OBJECT = {
    **_COMMON,
    "origin": FactType.STR,
    "referenced": FactType.BOOL,
    "is_group": FactType.BOOL,
}
CATALOG: Mapping[Subject, Mapping[str, FactType]] = {
    Subject.SECURITY_RULE: {
        **_COMMON,
        "enabled": FactType.BOOL,
        "action": FactType.STR,
        "position": FactType.INT,
        "rulebase": FactType.STR,
        "source_is_any": FactType.BOOL,
        "destination_is_any": FactType.BOOL,
        "service_is_any": FactType.BOOL,
        "application_is_any": FactType.BOOL,
        "user_is_any": FactType.BOOL,
        "source_zone_is_any": FactType.BOOL,
        "destination_zone_is_any": FactType.BOOL,
        "negated": FactType.BOOL,
        "logged": FactType.BOOL,
        "log_at_end": FactType.BOOL,
        "has_comment": FactType.BOOL,
        "has_profiles": FactType.BOOL,
        "has_schedule": FactType.BOOL,
        "expired": FactType.BOOL,
        "services": FactType.SERVICES,
        "service_approximated": FactType.BOOL,
        "shadowed": FactType.BOOL,
        "shadowed_by": FactType.STR,
        "redundant": FactType.BOOL,
    },
    Subject.RULEBASE: {
        **_COMMON,
        "implicit_action": FactType.STR,
        "implicit_log": FactType.BOOL,
        "rule_count": FactType.INT,
        "ends_with_explicit_deny": FactType.BOOL,
        "final_deny_logged": FactType.BOOL,
    },
    Subject.CONTEXT: {
        **_COMMON,
        "unparsed_count": FactType.INT,
        "rulebase_count": FactType.INT,
        "has_admin_access": FactType.BOOL,
    },
    Subject.ADMIN_ACCESS: {
        **_COMMON,
        "ntp_count": FactType.INT,
        "syslog_count": FactType.INT,
        "aaa_count": FactType.INT,
        "has_banner": FactType.BOOL,
        "session_timeout": FactType.INT,
        "snmp_versions": FactType.STRS,
        "local_account_count": FactType.INT,
    },
    Subject.ADMIN_SERVICE: {
        "name": FactType.STR,
        "interface": FactType.STR,
        "zone": FactType.STR,
        "protocols": FactType.STRS,
    },
    Subject.LOCAL_ACCOUNT: {
        "name": FactType.STR,
        "role": FactType.STR,
        "has_password": FactType.BOOL,
    },
    Subject.ADDRESS_OBJECT: {**_OBJECT, "kind": FactType.STR},
    Subject.SERVICE_OBJECT: {**_OBJECT, "protocol": FactType.INT},
}


@dataclass(frozen=True, slots=True)
class SubjectView:
    """Élément examiné et ses faits.

    Attributes:
        kind: nature du sujet.
        element_id: identifiant NIR de l'élément.
        name: nom affiché.
        device: nom de l'équipement.
        context: nom du contexte (vsys, VDOM…).
        vendor: constructeur de l'équipement.
        facts: valeurs des faits du catalogue.
    """

    kind: Subject
    element_id: str
    name: str
    device: str
    context: str
    vendor: str
    facts: Mapping[str, FactValue]


@dataclass(frozen=True, slots=True)
class Place:
    """Emplacement d'un sujet : équipement et contexte."""

    device: Device
    context: Context
    index: ContextIndex

    def view(
        self, kind: Subject, element_id: str, name: str, facts: dict[str, FactValue]
    ) -> SubjectView:
        """Construit la vue d'un sujet situé ici."""
        return SubjectView(
            kind,
            element_id,
            name,
            self.device.name,
            self.context.name,
            self.device.vendor.value,
            facts,
        )


def address_is_any(value: AddressSet) -> bool:
    """Vrai si l'ensemble couvre toute adresse (ou au moins tout l'espace IPv4)."""
    return value.is_any or IPV4_UNIVERSE.issubset(value.v4)


def service_is_any(value: ServiceSet) -> bool:
    """Vrai si l'ensemble couvre tout service."""
    return ANY_SERVICE.issubset(value)


def _ids(refs: RefList) -> frozenset[str] | None:
    """Identifiants d'une liste de références ; ``None`` pour « any »."""
    return None if refs == ANY else frozenset(refs)


def _covers_ids(outer: frozenset[str] | None, inner: frozenset[str] | None) -> bool:
    return outer is None or (inner is not None and inner <= outer)


@dataclass(frozen=True, slots=True)
class RuleSpace:
    """Trafic couvert par une règle, pour l'analyse de masquage."""

    rule: SecurityRule
    source_zones: frozenset[str] | None
    destination_zones: frozenset[str] | None
    sources: AddressSet
    destinations: AddressSet
    services: ServiceSet | None  # None : sémantique approchée (ex. application-default)
    applications: frozenset[str] | None
    users: frozenset[str] | None

    @classmethod
    def of(cls, rule: SecurityRule, index: ContextIndex) -> RuleSpace:
        """Calcule l'espace d'une règle."""
        approximated = vendor_hints.service_approximated(rule.vendor_extensions)
        return cls(
            rule,
            _ids(rule.source_zones),
            _ids(rule.destination_zones),
            index.resolve_addresses(rule.sources),
            index.resolve_addresses(rule.destinations),
            None if approximated else index.resolve_services(rule.services),
            _ids(rule.applications),
            _ids(rule.users),
        )

    def covers(self, other: RuleSpace) -> bool:
        """Vrai si tout trafic de ``other`` est aussi couvert par cette règle."""
        mine, theirs = self.rule, other.rule
        if mine.unmodeled or not _same_or_wider(mine, theirs):
            return False  # portée réelle peut-être plus étroite que les critères comparés
        if mine.negate_source or mine.negate_destination or theirs.negate_source:
            return False
        if theirs.negate_destination or mine.schedule_id not in {None, theirs.schedule_id}:
            return False
        return (
            _covers_ids(self.source_zones, other.source_zones)
            and _covers_ids(self.destination_zones, other.destination_zones)
            and _covers_ids(self.applications, other.applications)
            and _covers_ids(self.users, other.users)
            and other.sources.issubset(self.sources)
            and other.destinations.issubset(self.destinations)
            and self._covers_services(other)
        )

    def _covers_services(self, other: RuleSpace) -> bool:
        if self.services is None:
            return False
        if other.services is None:
            return service_is_any(self.services)
        return other.services.issubset(self.services)


def _same_or_wider(mine: SecurityRule, theirs: SecurityRule) -> bool:
    """Vrai si portée, catégories d'URL et état du poste de ``mine`` couvrent ceux de ``theirs``."""
    return (
        mine.rule_type in {RuleType.UNIVERSAL, theirs.rule_type}
        and _covers_ids(_ids(mine.url_categories), _ids(theirs.url_categories))
        and mine.source_hip in {(), theirs.source_hip}
        and mine.destination_hip in {(), theirs.destination_hip}
    )


def shadowing(rulebase: Rulebase, index: ContextIndex) -> dict[str, SecurityRule] | None:
    """Règle masquante de chaque règle active masquée ; ``None`` si la base est trop grande."""
    active = [r for r in rulebase.rules if r.enabled]
    if len(active) > MAX_SHADOW_RULES:
        return None
    spaces = [RuleSpace.of(rule, index) for rule in active]
    found: dict[str, SecurityRule] = {}
    for position, space in enumerate(spaces):
        for earlier in spaces[:position]:
            if earlier.covers(space):
                found[space.rule.id] = earlier.rule
                break
    return found


def is_expired(rule: SecurityRule, index: ContextIndex, at: datetime) -> bool:
    """Vrai si la plage horaire de la règle s'est terminée avant ``at`` (date d'import)."""
    if rule.schedule_id is None:
        return False
    schedule = next((s for s in index.context.schedules if s.id == rule.schedule_id), None)
    return schedule is not None and schedule.end is not None and schedule.end < at


def _rule_facts(
    rule: SecurityRule, position: int, rulebase: Rulebase, place: Place, at: datetime
) -> dict[str, FactValue]:
    index = place.index
    sources = index.resolve_addresses(rule.sources)
    destinations = index.resolve_addresses(rule.destinations)
    approximated = vendor_hints.service_approximated(rule.vendor_extensions)
    services = None if approximated else index.resolve_services(rule.services)
    source_any = address_is_any(sources) and not rule.negate_source
    destination_any = address_is_any(destinations) and not rule.negate_destination
    return {
        **_common(rule.name, rule.vendor_extensions, rule.tags),
        "enabled": rule.enabled,
        "action": rule.action.value,
        "position": position,
        "rulebase": rulebase.name,
        "source_is_any": source_any,
        "destination_is_any": destination_any,
        "service_is_any": service_is_any(services) if services is not None else None,
        "application_is_any": rule.applications == ANY,
        "user_is_any": rule.users == ANY,
        "source_zone_is_any": rule.source_zones == ANY,
        "destination_zone_is_any": rule.destination_zones == ANY,
        "negated": rule.negate_source or rule.negate_destination,
        "logged": rule.log.at_start or rule.log.at_end,
        "log_at_end": rule.log.at_end,
        "has_comment": bool(rule.comment and rule.comment.strip()),
        "has_profiles": bool(rule.profile_ids),
        "has_schedule": rule.schedule_id is not None,
        "expired": is_expired(rule, index, at),
        "services": services,
        "service_approximated": approximated,
    }


def _common(
    name: str, extensions: Mapping[str, object], tags: tuple[str, ...]
) -> dict[str, FactValue]:
    return {"name": name, "extensions": dict(extensions), "tags": tags}


def _is_deny_all(rule: SecurityRule, scope: MatchScope, index: ContextIndex) -> bool:
    """Vrai si la règle refuse tout le trafic de sa base.

    Dans une base propre à une interface, la zone de cette interface vaut « any ».
    """
    if rule.action is Action.ALLOW or rule.negate_source or rule.negate_destination:
        return False
    if vendor_hints.service_approximated(rule.vendor_extensions):
        return False
    return (
        (rule.source_zones == ANY or scope is MatchScope.INTERFACE_IN)
        and (rule.destination_zones == ANY or scope is MatchScope.INTERFACE_OUT)
        and rule.applications == ANY
        and address_is_any(index.resolve_addresses(rule.sources))
        and address_is_any(index.resolve_addresses(rule.destinations))
        and service_is_any(index.resolve_services(rule.services))
    )


def _rulebase_facts(rulebase: Rulebase, index: ContextIndex) -> dict[str, FactValue]:
    active = [r for r in rulebase.rules if r.enabled]
    last = active[-1] if active else None
    explicit = last is not None and _is_deny_all(last, rulebase.match_scope, index)
    logged_explicit = explicit and last is not None and (last.log.at_start or last.log.at_end)
    implicit_logged = rulebase.implicit_action is not Action.ALLOW and rulebase.implicit_log
    return {
        **_common(rulebase.name, rulebase.vendor_extensions, rulebase.tags),
        "implicit_action": rulebase.implicit_action.value,
        "implicit_log": rulebase.implicit_log,
        "rule_count": len(rulebase.rules),
        "ends_with_explicit_deny": explicit,
        "final_deny_logged": logged_explicit or (not explicit and implicit_logged),
    }


def _admin_facts(admin: AdminAccess) -> dict[str, FactValue]:
    return {
        **_common(admin.name, admin.vendor_extensions, admin.tags),
        "ntp_count": len(admin.ntp_servers),
        "syslog_count": len(admin.syslog_servers),
        "aaa_count": len(admin.aaa_servers),
        "has_banner": bool(admin.banner and admin.banner.strip()),
        "session_timeout": admin.session_timeout_minutes,
        "snmp_versions": tuple(v.lower() for v in admin.snmp_versions),
        "local_account_count": len(admin.local_accounts),
    }


def _configured(context: Context) -> list[Rulebase]:
    """Bases de règles hors règles par défaut, que les contrôles ne visent pas encore."""
    return [rulebase for rulebase in context.rulebases if rulebase.stage is not Stage.DEFAULT]


def referenced_ids(context: Context) -> set[str]:
    """Identifiants d'adresses et de services utilisés, directement ou via un groupe utilisé."""
    direct: set[str] = set()
    for rulebase in _configured(context):
        for rule in rulebase.rules:
            direct.update(_refs(rule.sources, rule.destinations, rule.services))
    for nat_rulebase in context.nat_rulebases:
        for nat in nat_rulebase.rules:
            direct.update(_nat_refs(nat))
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


@dataclass
class SubjectCollector:
    """Construit, à la demande et une seule fois par nature, les sujets d'un document.

    Attributes:
        document: document audité.
        notes: remarques de couverture (analyses abandonnées), reprises dans le rapport.
    """

    document: NirDocument
    notes: list[str] = field(default_factory=list)
    _cache: dict[Subject, list[SubjectView]] = field(default_factory=dict)
    _places: list[Place] | None = None

    def places(self) -> list[Place]:
        """Tous les contextes du document, avec leur index."""
        if self._places is None:
            self._places = [
                Place(device, context, ContextIndex(context))
                for device in self.document.devices
                for context in device.contexts
            ]
        return self._places

    def subjects(self, kind: Subject) -> list[SubjectView]:
        """Sujets de la nature ``kind`` (calculés au premier appel)."""
        if kind not in self._cache:
            builder = _BUILDERS[kind]
            self._cache[kind] = [view for place in self.places() for view in builder(self, place)]
        return self._cache[kind]

    @property
    def imported_at(self) -> datetime:
        """Date d'import, référence des règles expirées."""
        return self.document.meta.imported_at

    def shared_usage(self, device: Device) -> set[str]:
        """Noms d'objets utilisés dans au moins un contexte de l'équipement (objets partagés)."""
        names: set[str] = set()
        for place in self.places():
            if place.device is device:
                used = referenced_ids(place.context)
                names.update(e.name for e in _objects(place.context) if e.id in used)
        return names


def _objects(context: Context) -> Iterable[NirElement]:
    return (*context.addresses, *context.address_groups, *context.services, *context.service_groups)


def _security_rules(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    for rulebase in _configured(place.context):
        shadows = shadowing(rulebase, place.index)
        if shadows is None:
            collector.notes.append(
                f"{place.context.name}/{rulebase.name} : plus de {MAX_SHADOW_RULES} règles, "
                "analyse de masquage non effectuée"
            )
        for position, rule in enumerate(rulebase.rules, start=1):
            facts = _rule_facts(rule, position, rulebase, place, collector.imported_at)
            facts.update(_shadow_facts(rule, shadows))
            yield place.view(Subject.SECURITY_RULE, rule.id, rule.name, facts)


def _shadow_facts(
    rule: SecurityRule, shadows: dict[str, SecurityRule] | None
) -> dict[str, FactValue]:
    if shadows is None or not rule.enabled:
        return {"shadowed": None, "shadowed_by": None, "redundant": None}
    by = shadows.get(rule.id)
    return {
        "shadowed": by is not None,
        "shadowed_by": by.name if by is not None else None,
        "redundant": by is not None and by.action is rule.action,
    }


def _rulebases(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    for rulebase in _configured(place.context):
        facts = _rulebase_facts(rulebase, place.index)
        yield place.view(Subject.RULEBASE, rulebase.id, rulebase.name, facts)


def _contexts(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    ctx = place.context
    facts: dict[str, FactValue] = {
        **_common(ctx.name, ctx.vendor_extensions, ctx.tags),
        "unparsed_count": len(ctx.unparsed),
        "rulebase_count": len(_configured(ctx)),
        "has_admin_access": ctx.admin_access is not None,
    }
    yield place.view(Subject.CONTEXT, ctx.id, ctx.name, facts)


def _admin_accesses(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    admin = place.context.admin_access
    if admin is None:
        return
    facts = _admin_facts(admin)
    parser = collector.document.meta.parser
    unknown = sorted(vendor_hints.unmodeled_admin_facts(parser))
    if unknown:
        collector.notes.append(f"{parser} : faits non analysés ({', '.join(unknown)})")
    if vendor_hints.services_only(admin.vendor_extensions):
        unknown = sorted(vendor_hints.GLOBAL_ADMIN_FACTS)
    for name in unknown:
        facts[name] = None
    yield place.view(Subject.ADMIN_ACCESS, admin.id, admin.name, facts)


def _admin_services(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    admin = place.context.admin_access
    if admin is None:
        return
    interfaces = {i.id: i for i in place.context.interfaces}
    zones = {z.id: z.name for z in place.context.zones}
    for service in admin.services:
        interface = interfaces.get(service.interface_id)
        name = interface.name if interface else service.interface_id
        zone = zones.get(interface.zone_id) if interface and interface.zone_id else None
        facts: dict[str, FactValue] = {
            "name": name,
            "interface": name,
            "zone": zone,
            "protocols": tuple(p.lower() for p in service.protocols),
        }
        yield place.view(Subject.ADMIN_SERVICE, service.interface_id, name, facts)


def _local_accounts(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    admin = place.context.admin_access
    if admin is None:
        return
    for account in admin.local_accounts:
        facts: dict[str, FactValue] = {
            "name": account.name,
            "role": account.role,
            "has_password": account.password is not None,
        }
        yield place.view(Subject.LOCAL_ACCOUNT, f"{admin.id}/{account.name}", account.name, facts)


def _object_facts(
    element: NirElement, used: set[str], shared_used: set[str]
) -> dict[str, FactValue]:
    origin = vendor_hints.origin(element.vendor_extensions)
    referenced = element.id in used or (origin == "shared" and element.name in shared_used)
    return {
        **_common(element.name, element.vendor_extensions, element.tags),
        "origin": origin,
        "referenced": referenced,
        "is_group": isinstance(element, AddressGroup | ServiceGroup),
    }


def _address_objects(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    used = referenced_ids(place.context)
    shared_used = collector.shared_usage(place.device)
    for element in (*place.context.addresses, *place.context.address_groups):
        facts = _object_facts(element, used, shared_used)
        facts["kind"] = element.kind.value if isinstance(element, AddressObject) else "group"
        yield place.view(Subject.ADDRESS_OBJECT, element.id, element.name, facts)


def _service_objects(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    used = referenced_ids(place.context)
    shared_used = collector.shared_usage(place.device)
    for element in (*place.context.services, *place.context.service_groups):
        facts = _object_facts(element, used, shared_used)
        facts["protocol"] = element.protocol if isinstance(element, ServiceObject) else None
        yield place.view(Subject.SERVICE_OBJECT, element.id, element.name, facts)


_BUILDERS = {
    Subject.SECURITY_RULE: _security_rules,
    Subject.RULEBASE: _rulebases,
    Subject.CONTEXT: _contexts,
    Subject.ADMIN_ACCESS: _admin_accesses,
    Subject.ADMIN_SERVICE: _admin_services,
    Subject.LOCAL_ACCOUNT: _local_accounts,
    Subject.ADDRESS_OBJECT: _address_objects,
    Subject.SERVICE_OBJECT: _service_objects,
}
