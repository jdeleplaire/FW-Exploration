"""Règle par noms ↔ règle du NIR, avec les conventions de nommage de PAN-OS.

La résolution est celle du parseur (:class:`~fwaudit.parsers.paloalto.builder.ContextBuilder`) : une
règle modifiée désigne les mêmes éléments, aux mêmes identifiants, qu'une règle importée.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.model.base import NirElement
from fwaudit.model.draft import ANY_NAME, MATCH_FIELDS, RuleDraft
from fwaudit.model.objects import RefList
from fwaudit.model.policy import LogSetting, SecurityRule
from fwaudit.parsers.paloalto.builder import ContextBuilder, Namespace, ParseState
from fwaudit.parsers.paloalto.policy import refs
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    ACTIONS,
    ANY,
    APPLICATION_DEFAULT,
    CANONICAL_ACTIONS,
    EXT_ACTION,
    EXT_LOG_END_DEFAULT,
    EXT_SERVICE,
    EXT_UNRESOLVED,
    SPACE_APPLICATION,
    SPACE_EXTERNAL,
    SPACE_LOG,
    SPACE_PROFILE,
    SPACE_URL,
)

#: Référence d'une règle → natures d'éléments qui peuvent la porter.
KINDS: Final[dict[str, tuple[str, ...]]] = {
    "zone": ("zone",),
    "address": ("address", "address_group"),
    "external": ("external",),
    "user": ("user_group",),
    "application": ("application",),
    "service": ("service", "service_group"),
    "url": ("url",),
    "profile": ("profile",),
    "log": ("log",),
    "schedule": ("schedule",),
}


@dataclass(frozen=True, slots=True)
class KnownNames:
    """Noms définis dans un contexte.

    Attributes:
        context_id: identifiant du contexte.
        context: nom du contexte.
        names: par référence (voir :data:`KINDS`), nom → identifiant ; un profil se nomme
            ``type:nom``.
    """

    context_id: str
    context: str
    names: Mapping[str, Mapping[str, str]]


@dataclass
class Resolution:
    """Règle résolue dans un contexte.

    Attributes:
        rule: règle du NIR.
        added: éléments à créer : adresse en clair, application du catalogue, utilisateur…
        unknown: noms introuvables dans ce contexte, avec leur nature.
    """

    rule: SecurityRule
    added: list[NirElement] = field(default_factory=list)
    unknown: set[tuple[str, str]] = field(default_factory=set)


_LABELS: Final = {
    "address_group": "adresse",
    "service_group": "service",
    "zone": "zone",
    "log": "profil de log",
    "profile": "profil",
}


#: Référence → champs de la règle qui peuvent la citer.
_CITING: Final[dict[str, tuple[str, ...]]] = {
    "zone": ("source_zones", "destination_zones"),
    "address": ("sources", "destinations"),
    "external": ("sources", "destinations", "url_categories"),
    "user": ("users",),
    "application": ("applications",),
    "service": ("services",),
    "url": ("url_categories",),
    "profile": ("profiles",),
    "log": ("log_profile",),
    "schedule": ("schedule",),
}


def names_cited(
    draft: RuleDraft, fields: frozenset[str] = frozenset(RuleDraft.model_fields)
) -> dict[str, set[str]]:
    """Noms cités par les champs ``fields`` de la règle, par référence."""
    found: dict[str, set[str]] = {}
    for reference, citing in _CITING.items():
        names: set[str] = set()
        for field_name in citing:
            if field_name in fields:
                value = getattr(draft, field_name)
                names |= set(value) if isinstance(value, tuple) else {value} if value else set()
        found[reference] = (
            {name.partition("/")[2] for name in names} if reference == "profile" else names
        )
    return found


def _builder(known: KnownNames) -> ContextBuilder:
    """Accumulateur vide qui connaît les noms du contexte."""
    state = ParseState(Walker(xml.new_element("config")), "copie de travail", b"")
    ctx = ContextBuilder(known.context_id, known.context, state, "")
    found = {reference: dict(known.names.get(reference, {})) for reference in KINDS}
    ctx.address_names = Namespace(found["address"])
    ctx.service_names = Namespace(found["service"])
    ctx.zone_names = found["zone"]
    ctx.spaces = {
        SPACE_APPLICATION: Namespace(found["application"]),
        SPACE_EXTERNAL: Namespace(found["external"]),
        SPACE_LOG: Namespace(found["log"]),
        SPACE_PROFILE: Namespace(found["profile"]),
        SPACE_URL: Namespace(found["url"]),
    }
    return ctx


def _added(ctx: ContextBuilder) -> list[NirElement]:
    return [
        *ctx.zones,
        *ctx.addresses,
        *ctx.address_groups,
        *ctx.service_groups,
        *ctx.applications.values(),
        *ctx.user_groups.values(),
        *ctx.profiles.values(),
        *ctx.url_categories.values(),
        *ctx.log_profiles,
    ]


def _extensions(base: SecurityRule, draft: RuleDraft) -> dict[str, JsonValue]:
    """Extensions de la règle, mises en accord avec l'action, le service et les logs."""
    found = dict(base.vendor_extensions)
    for key in (EXT_ACTION, EXT_SERVICE):
        found.pop(key, None)
    if draft.action != ACTIONS[draft.action].value:
        found[EXT_ACTION] = draft.action
    if draft.services == (APPLICATION_DEFAULT,):
        found[EXT_SERVICE] = APPLICATION_DEFAULT
    if not draft.log_end:
        found.pop(EXT_LOG_END_DEFAULT, None)
    return found


def resolve(
    base: SecurityRule, draft: RuleDraft, known: KnownNames, changed: frozenset[str]
) -> Resolution:
    """Applique ``draft`` à la règle ``base`` dans un contexte.

    Args:
        base: règle d'origine, dont sont gardés identité, emplacement et éléments non interprétés.
        draft: contenu voulu.
        known: noms du contexte.
        changed: champs qui diffèrent de la règle d'origine, tous pour une règle créée.
    """
    ctx = _builder(known)
    users = known.names.get("user", {})
    schedules = known.names.get("schedule", {})
    log = LogSetting(at_start=draft.log_start, at_end=draft.log_end)

    def names(values: tuple[str, ...], find: Callable[[str], str]) -> RefList:
        return refs(list(values), find)

    default_ports = draft.services == (APPLICATION_DEFAULT,)
    # Seuls les champs modifiés sont résolus : les autres gardent exactement leur lecture d'origine.
    builders: dict[str, Callable[[], dict[str, Any]]] = {
        "name": lambda: {"name": draft.name},
        "enabled": lambda: {"enabled": draft.enabled},
        "action": lambda: {"action": ACTIONS[draft.action]},
        "source_zones": lambda: {"source_zones": names(draft.source_zones, ctx.zone_ref)},
        "destination_zones": lambda: {
            "destination_zones": names(draft.destination_zones, ctx.zone_ref)
        },
        "sources": lambda: {"sources": names(draft.sources, ctx.address_ref)},
        "destinations": lambda: {"destinations": names(draft.destinations, ctx.address_ref)},
        "negate_source": lambda: {"negate_source": draft.negate_source},
        "negate_destination": lambda: {"negate_destination": draft.negate_destination},
        "services": lambda: {
            "services": ANY if default_ports else names(draft.services, ctx.service_ref),
            "application_default": default_ports,
        },
        "applications": lambda: {"applications": names(draft.applications, ctx.application_ref)},
        "users": lambda: {
            "users": names(draft.users, lambda name: users.get(name) or ctx.user_ref(name))
        },
        "url_categories": lambda: {"url_categories": names(draft.url_categories, ctx.url_ref)},
        "schedule": lambda: {"schedule_id": schedules.get(draft.schedule or "")},
        "profiles": lambda: {
            "profile_ids": tuple(ctx.profile_ref(*p.split("/", 1)) for p in draft.profiles)
        },
        "log_start": lambda: {"log": log},
        "log_end": lambda: {"log": log},
        "log_profile": lambda: {
            "log_profile_id": ctx.log_profile_ref(draft.log_profile) if draft.log_profile else None
        },
        "rule_type": lambda: {"rule_type": draft.rule_type},
        "source_hip": lambda: {"source_hip": draft.source_hip},
        "destination_hip": lambda: {"destination_hip": draft.destination_hip},
        "tags": lambda: {"tags": draft.tags},
        "comment": lambda: {"comment": draft.comment},
    }
    fields: dict[str, Any] = {"vendor_extensions": _extensions(base, draft)}
    for attribute in changed:
        fields |= builders[attribute]()
    if changed & MATCH_FIELDS:
        fields["hits"] = None
    added = _added(ctx)
    unknown = {
        (_LABELS[e.id.rpartition("-")[0]], e.name)
        for e in added
        if e.vendor_extensions.get(EXT_UNRESOLVED)
    }
    if draft.schedule and "schedule" in changed and fields["schedule_id"] is None:
        unknown.add(("plage horaire", draft.schedule))
    return Resolution(base.model_copy(update=fields), added, unknown)


def describe(rule: SecurityRule, names: Mapping[str, str]) -> RuleDraft:
    """Règle par noms.

    Args:
        rule: règle du NIR.
        names: nom de chaque élément cité ; ``type/nom`` pour un profil.
    """

    def listed(values: RefList) -> tuple[str, ...]:
        return ANY_NAME if values == ANY else tuple(names[value] for value in values)

    extensions = rule.vendor_extensions
    return RuleDraft(
        name=rule.name,
        enabled=rule.enabled,
        action=str(extensions.get(EXT_ACTION, CANONICAL_ACTIONS[rule.action])),
        source_zones=listed(rule.source_zones),
        destination_zones=listed(rule.destination_zones),
        sources=listed(rule.sources),
        negate_source=rule.negate_source,
        destinations=listed(rule.destinations),
        negate_destination=rule.negate_destination,
        users=listed(rule.users),
        applications=listed(rule.applications),
        services=(APPLICATION_DEFAULT,) if rule.application_default else listed(rule.services),
        url_categories=listed(rule.url_categories),
        source_hip=rule.source_hip,
        destination_hip=rule.destination_hip,
        profiles=tuple(names[p] for p in rule.profile_ids),
        log_start=rule.log.at_start,
        log_end=rule.log.at_end,
        log_profile=names[rule.log_profile_id] if rule.log_profile_id else None,
        schedule=names[rule.schedule_id] if rule.schedule_id else None,
        rule_type=rule.rule_type,
        tags=rule.tags,
        comment=rule.comment,
    )
