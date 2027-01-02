"""Faits calculés à partir du NIR, sur lesquels portent les conditions des règles.

Chaque **sujet** (règle de sécurité, base de règles, accès d'administration…) expose les faits de
son catalogue (:mod:`fwaudit.audit.catalog`). Quand une valeur n'est pas connue avec certitude, le
fait vaut ``None`` : le contrôle est alors « indéterminé » pour ce sujet, et le dit.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from fwaudit.audit import vendor_hints
from fwaudit.audit.catalog import FactValue
from fwaudit.audit.rules import Subject
from fwaudit.audit.shadowing import MAX_NAMED, MAX_RULES, Verdict, shadowing
from fwaudit.audit.space import ApplicationSide, RuleSpace, SpaceBuilder
from fwaudit.audit.usage import DeviceUsage, Duplicate, duplicates, is_referenced, referenced_ids
from fwaudit.model.addresses import IPV4_UNIVERSE, AddressSet
from fwaudit.model.base import NirElement, Origin, SourceRef
from fwaudit.model.document import NirDocument
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressGroup, AddressObject, ServiceGroup, ServiceObject
from fwaudit.model.policy import (
    Action,
    AdminAccess,
    Context,
    Device,
    MatchScope,
    Rulebase,
    RuleType,
    SecurityRule,
    Stage,
)

ANY = "any"
#: L'heure d'une plage horaire est locale à l'équipement, dont le fuseau est inconnu.
CLOCK_MARGIN = timedelta(hours=14)
_NO_VERDICT = Verdict(None, doubt="règles trop nombreuses pour l'analyse")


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
        source: emplacement dans le fichier importé.
        context_id: identifiant du contexte.
        origin: niveau qui définit l'élément.
        value_origins: niveau qui définit chaque valeur, s'il est connu.
        variant: distingue deux éléments de même nom à un même niveau (étape, protocole).
    """

    kind: Subject
    element_id: str
    name: str
    device: str
    context: str
    vendor: str
    facts: Mapping[str, FactValue]
    source: SourceRef | None = None
    context_id: str = ""
    origin: Origin | None = None
    value_origins: Mapping[str, Origin] = field(default_factory=dict)
    variant: str = ""


@dataclass(frozen=True, slots=True)
class Named:
    """Désignation d'un élément examiné.

    Attributes:
        ident: identifiant, unique dans le document.
        name: nom.
        origin: niveau qui le définit.
        variant: voir :attr:`SubjectView.variant`.
    """

    ident: str
    name: str
    origin: Origin | None
    variant: str = ""


@dataclass(frozen=True, slots=True)
class Place:
    """Emplacement d'un sujet : équipement et contexte."""

    device: Device
    context: Context
    index: ContextIndex

    def view(self, kind: Subject, element: NirElement, facts: dict[str, FactValue]) -> SubjectView:
        """Construit la vue d'un élément situé ici."""
        return self.part(kind, element, Named(element.id, element.name, element.origin), facts)

    def part(
        self,
        kind: Subject,
        element: NirElement,
        named: Named,
        facts: dict[str, FactValue],
    ) -> SubjectView:
        """Construit la vue d'une partie d'élément (compte local, service d'interface)."""
        return SubjectView(
            kind,
            named.ident,
            named.name,
            self.device.name,
            self.context.name,
            self.device.vendor.value,
            facts,
            element.source_ref,
            self.context.id,
            named.origin,
            element.value_origins,
            named.variant,
        )


def address_is_any(value: AddressSet) -> bool:
    """Vrai si l'ensemble couvre toute adresse (ou au moins tout l'espace IPv4)."""
    return value.is_any or IPV4_UNIVERSE.issubset(value.v4)


def is_expired(rule: SecurityRule, index: ContextIndex, at: datetime) -> bool | None:
    """La plage horaire de la règle s'est-elle terminée avant ``at`` (date d'import) ?"""
    if rule.schedule_id is None:
        return False
    schedule = next((s for s in index.context.schedules if s.id == rule.schedule_id), None)
    if schedule is None:
        return None
    if schedule.end is None:
        return False if vendor_hints.never_ends(schedule.recurrence) else None
    end = schedule.end if schedule.end.tzinfo else schedule.end.replace(tzinfo=UTC)
    if abs(end - at) <= CLOCK_MARGIN:
        return None
    return end < at


def _rule_facts(space: RuleSpace, verdict: Verdict | None, place: Place) -> dict[str, FactValue]:
    """Faits d'une règle tirés du trafic qu'elle couvre."""
    rule = space.rule
    applications = space.applications
    return {
        **_common(rule),
        "enabled": rule.enabled,
        "action": rule.action.value,
        "source_is_any": address_is_any(space.sources.value) and not rule.negate_source,
        "destination_is_any": address_is_any(space.destinations.value)
        and not rule.negate_destination,
        "service_is_any": space.services.is_any,
        "services": space.services.exact,
        "application_default": rule.application_default,
        "application_is_any": applications.names is None,
        "applications": _application_names(applications),
        "user_is_any": rule.users == ANY,
        "source_zone_is_any": rule.source_zones == ANY,
        "destination_zone_is_any": rule.destination_zones == ANY,
        "negated": rule.negate_source or rule.negate_destination,
        "logged": rule.log.at_start or rule.log.at_end,
        "log_at_end": rule.log.at_end,
        "has_comment": bool(rule.comment and rule.comment.strip()),
        "has_profiles": bool(rule.profile_ids),
        "has_schedule": rule.schedule_id is not None,
        "has_hits": rule.hits is not None,
        "hit_count": rule.hits.count if rule.hits is not None else None,
        **_shadow_facts(verdict),
    }


def _application_names(side: ApplicationSide) -> tuple[str, ...] | None:
    """Applications développées, ``any`` si toutes ; ``None`` si un filtre en cache d'autres."""
    if side.names is None:
        return (ANY,)
    return None if side.opaque else tuple(sorted(side.names))


def _shadow_facts(verdict: Verdict | None) -> dict[str, FactValue]:
    """Faits de masquage ; une règle inactive n'a pas de conclusion."""
    if verdict is None:
        return dict.fromkeys(("shadowed", "shadowed_by", "shadow_doubt", "redundant"))
    names = ", ".join(rule.name for rule in verdict.by[:MAX_NAMED])
    if len(verdict.by) > MAX_NAMED:
        names += f" et {len(verdict.by) - MAX_NAMED} autres"
    return {
        "shadowed": verdict.shadowed,
        "shadowed_by": names or None,
        "shadow_doubt": verdict.doubt,
        "redundant": False if verdict.shadowed is False else verdict.same_action,
    }


def _common(element: NirElement) -> dict[str, FactValue]:
    return {
        "name": element.name,
        "extensions": dict(element.vendor_extensions),
        "tags": element.tags,
    }


def _is_deny_all(space: RuleSpace, scope: MatchScope) -> bool:
    """Vrai si la règle refuse, à coup sûr, tout trafic entre zones de sa base.

    Dans une base propre à une interface, la zone de cette interface vaut « any ».
    """
    rule = space.rule
    restricted = (
        rule.unmodeled
        or rule.schedule_id
        or rule.source_hip
        or rule.destination_hip
        or rule.negate_source
        or rule.negate_destination
        or rule.rule_type is RuleType.INTRAZONE
    )
    if rule.action is Action.ALLOW or restricted:
        return False
    return (
        (rule.source_zones == ANY or scope is MatchScope.INTERFACE_IN)
        and (rule.destination_zones == ANY or scope is MatchScope.INTERFACE_OUT)
        and rule.applications == ANY
        and rule.users == ANY
        and rule.url_categories == ANY
        and address_is_any(space.sources.value)
        and address_is_any(space.destinations.value)
        and space.services.is_any
    )


def configured(context: Context) -> list[Rulebase]:
    """Bases de règles hors règles par défaut, dans l'ordre d'évaluation."""
    bases = [b for b in context.rulebases if b.stage is not Stage.DEFAULT]
    return sorted(bases, key=lambda b: b.order)


def _default_deny_logged(context: Context) -> bool:
    """Vrai si une règle par défaut, hors trafic intra-zone, refuse en journalisant."""
    return any(
        rule.action is not Action.ALLOW
        and rule.rule_type is not RuleType.INTRAZONE
        and (rule.log.at_start or rule.log.at_end)
        for base in context.rulebases
        if base.stage is Stage.DEFAULT
        for rule in base.rules
    )


def _rulebase_facts(
    rulebase: Rulebase, place: Place, builder: SpaceBuilder
) -> dict[str, FactValue]:
    active = [r for r in rulebase.rules if r.enabled]
    last = active[-1] if active else None
    explicit = last is not None and _is_deny_all(builder.space(last), rulebase.match_scope)
    logged_explicit = explicit and last is not None and (last.log.at_start or last.log.at_end)
    implicit = rulebase.implicit_action is not Action.ALLOW and rulebase.implicit_log
    by_default = implicit or _default_deny_logged(place.context)
    return {
        **_common(rulebase),
        "implicit_action": rulebase.implicit_action.value,
        "implicit_log": rulebase.implicit_log,
        "rule_count": len(rulebase.rules),
        "is_last": rulebase is configured(place.context)[-1],
        "ends_with_explicit_deny": explicit,
        "final_deny_logged": logged_explicit or (not explicit and by_default),
    }


def _admin_facts(admin: AdminAccess) -> dict[str, FactValue]:
    return {
        **_common(admin),
        "global_settings": not vendor_hints.services_only(admin.vendor_extensions),
        "ntp_count": len(admin.ntp_servers),
        "syslog_count": len(admin.syslog_servers),
        "aaa_count": len(admin.aaa_servers),
        "has_banner": bool(admin.banner and admin.banner.strip()),
        "session_timeout": admin.session_timeout_minutes,
        "snmp_versions": tuple(v.lower() for v in admin.snmp_versions),
        "local_account_count": len(admin.local_accounts),
    }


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
    _usages: dict[str, DeviceUsage] = field(default_factory=dict)
    _builders: dict[str, SpaceBuilder] = field(default_factory=dict)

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

    def usage(self, device: Device) -> DeviceUsage:
        """Usages des objets à l'échelle de l'équipement."""
        if device.id not in self._usages:
            self._usages[device.id] = DeviceUsage.of(device)
        return self._usages[device.id]

    def spaces(self, place: Place) -> SpaceBuilder:
        """Calcul du trafic couvert par les règles du contexte."""
        if place.context.id not in self._builders:
            self._builders[place.context.id] = SpaceBuilder(place.index)
        return self._builders[place.context.id]


def _security_rules(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    builder = collector.spaces(place)
    verdicts = shadowing(place.context, builder)
    if verdicts is None:
        collector.notes.append(
            f"{place.context.name} : plus de {MAX_RULES} règles actives, analyse de masquage non "
            "effectuée"
        )
    position = 0
    for rulebase in configured(place.context):
        for rule in rulebase.rules:
            position += 1
            verdict = verdicts.get(rule.id) if verdicts is not None else _NO_VERDICT
            facts = _rule_facts(builder.space(rule), verdict, place)
            facts["position"] = position
            facts["rulebase"] = rulebase.name
            facts["expired"] = is_expired(rule, place.index, collector.imported_at)
            named = Named(rule.id, rule.name, rule.origin, rule.stage.value)
            yield place.part(Subject.SECURITY_RULE, rule, named, facts)


def _rulebases(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    for rulebase in configured(place.context):
        facts = _rulebase_facts(rulebase, place, collector.spaces(place))
        yield place.view(Subject.RULEBASE, rulebase, facts)


def _contexts(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    ctx = place.context
    facts: dict[str, FactValue] = {
        **_common(ctx),
        "unparsed_count": len(ctx.unparsed),
        "rulebase_count": len(configured(ctx)),
        "has_admin_access": ctx.admin_access is not None,
    }
    yield place.view(Subject.CONTEXT, ctx, facts)


def _admin_accesses(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    admin = place.context.admin_access
    if admin is None:
        return
    facts = _admin_facts(admin)
    parser = collector.document.meta.parser
    unknown = vendor_hints.unmodeled_admin_facts(parser)
    if unknown:
        collector.notes.append(f"{parser} : faits non analysés ({', '.join(sorted(unknown))})")
    if vendor_hints.services_only(admin.vendor_extensions):
        unknown = vendor_hints.GLOBAL_ADMIN_FACTS
    elif vendor_hints.centrally_described(place.device.vendor_extensions):
        unknown |= {name for name in vendor_hints.GLOBAL_ADMIN_FACTS if not facts[name]}
    facts.update(dict.fromkeys(unknown))
    yield place.view(Subject.ADMIN_ACCESS, admin, facts)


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
        named = Named(service.interface_id, name, service.origin)
        yield place.part(Subject.ADMIN_SERVICE, interface or admin, named, facts)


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
        ident = f"{admin.id}/{account.name}"
        named = Named(ident, account.name, account.origin)
        yield place.part(Subject.LOCAL_ACCOUNT, admin, named, facts)


@dataclass
class _Objects:
    """Faits communs des objets d'un contexte."""

    usage: DeviceUsage
    used: set[str]
    doubles: Mapping[str, Duplicate]
    dynamic: bool

    def facts(self, element: NirElement) -> dict[str, FactValue]:
        """Origine, usage et doublon d'un objet."""
        double = self.doubles.get(element.id)
        return {
            **_common(element),
            "origin": vendor_hints.origin(element.vendor_extensions),
            "referenced": is_referenced(element, self.used, self.usage, dynamic=self.dynamic),
            "referenced_by_name": element.name in self.usage.quoted,
            "is_group": isinstance(element, AddressGroup | ServiceGroup),
            "duplicated": (True if double.certain else None) if double else False,
            "duplicate_of": double.of if double else None,
        }


def _first_place(collector: SubjectCollector, place: Place, element: NirElement) -> bool:
    """Faux pour un objet partagé déjà examiné dans un contexte précédent de l'équipement."""
    if vendor_hints.origin(element.vendor_extensions) != "shared":
        return True
    first = next(p for p in collector.places() if p.device is place.device)
    return first.context is place.context


def _address_objects(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    ctx = place.context
    elements = (*ctx.addresses, *ctx.address_groups)
    objects = _Objects(
        collector.usage(place.device),
        referenced_ids(ctx),
        duplicates(elements),
        any(group.dynamic_filter is not None for group in ctx.address_groups),
    )
    for element in elements:
        if _first_place(collector, place, element):
            kind = element.kind.value if isinstance(element, AddressObject) else "group"
            facts = {**objects.facts(element), "kind": kind}
            yield place.view(Subject.ADDRESS_OBJECT, element, facts)


def _service_objects(collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    ctx = place.context
    elements = (*ctx.services, *ctx.service_groups)
    objects = _Objects(
        collector.usage(place.device), referenced_ids(ctx), duplicates(elements), dynamic=False
    )
    for element in elements:
        if _first_place(collector, place, element):
            protocol = element.protocol if isinstance(element, ServiceObject) else None
            facts = {**objects.facts(element), "protocol": protocol}
            yield place.view(Subject.SERVICE_OBJECT, element, facts)


def _crypto_profiles(_collector: SubjectCollector, place: Place) -> Iterator[SubjectView]:
    for profile in place.context.crypto_profiles:
        # Sans aucune valeur : profil livré avec l'équipement ou introuvable, contenu inconnu.
        known = bool(profile.encryption or profile.authentication)
        facts: dict[str, FactValue] = {
            "name": profile.name,
            "protocol": profile.protocol.value,
            "encryption": profile.encryption if known else None,
            "authentication": profile.authentication if known else None,
            "dh_groups": profile.dh_groups or None,
        }
        named = Named(profile.id, profile.name, profile.origin, profile.protocol.value)
        yield place.part(Subject.CRYPTO_PROFILE, profile, named, facts)


_BUILDERS = {
    Subject.SECURITY_RULE: _security_rules,
    Subject.RULEBASE: _rulebases,
    Subject.CONTEXT: _contexts,
    Subject.ADMIN_ACCESS: _admin_accesses,
    Subject.ADMIN_SERVICE: _admin_services,
    Subject.LOCAL_ACCOUNT: _local_accounts,
    Subject.ADDRESS_OBJECT: _address_objects,
    Subject.SERVICE_OBJECT: _service_objects,
    Subject.CRYPTO_PROFILE: _crypto_profiles,
}
