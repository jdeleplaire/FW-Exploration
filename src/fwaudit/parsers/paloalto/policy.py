"""Politique PAN-OS : règles de sécurité et règles NAT d'un vsys.

Sémantique retenue :

* une base de règles de sécurité globale par vsys, premier correspondant ; l'action implicite de
  fin de base (``interzone-default``) est un refus, le trafic intra-zone étant autorisé par
  défaut (``intrazone-default``). Ces deux règles figurent dans une base d'étape ``default``,
  évaluée en dernier, avec l'origine de leur éventuelle redéfinition ;
* les adresses des règles de sécurité sont exprimées **avant NAT** ;
* le NAT est évalué **avant** la politique de sécurité.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pydantic import JsonValue

from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, OriginLevel, make_id
from fwaudit.model.objects import AnyRef, RefList
from fwaudit.model.policy import (
    Action,
    LogSetting,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    RuleType,
    SecurityRule,
    Stage,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.capture import unique
from fwaudit.parsers.paloalto.objects import common_fields
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.vendors.paloalto import (
    ACTIONS,
    ANY,
    APPLICATION_DEFAULT,
    EXT_ACTION,
    EXT_BIDIRECTIONAL,
    EXT_LOG_END_DEFAULT,
    EXT_NAT_SOURCE,
    EXT_OVERRIDDEN,
    EXT_PREDEFINED,
    EXT_SERVICE,
)

EXT_INTRAZONE: JsonValue = "allow"
EXT_INTRAZONE_KEY = "paloalto.intrazone_default"
EXT_NO_TRANSLATION = "paloalto.no_translation"

#: Critères obligatoires (au moins un membre) : leur absence n'est jamais lue comme « any ».
REQUIRED_SECURITY = ("from", "to", "source", "destination", "application", "service")
REQUIRED_NAT = ("from", "to", "source", "destination")
#: Critères facultatifs (absents : « any ») qui, présents, doivent être lisibles.
OPTIONAL_SECURITY = ("source-user", "category", "source-hip", "destination-hip")
#: Valeurs texte facultatives (absentes : « any ») qui, présentes, doivent être lisibles.
OPTIONAL_NAT_TEXT = ("service",)

#: Éléments d'une règle sans effet sur le trafic qu'elle couvre : conservés sans signalement.
NEUTRAL_RULE_TAGS = frozenset(
    {"target", "group-tag", "option", "qos", "icmp-unreachable", "audit-comment"}
)
#: Critères d'une règle NAT, lus par :func:`parse_nat_rule`.
NAT_TAGS = frozenset(REQUIRED_NAT)
#: Règles par défaut de PAN-OS : nom, portée, action.
DEFAULT_RULES = (
    ("intrazone-default", RuleType.INTRAZONE, Action.ALLOW),
    ("interzone-default", RuleType.INTERZONE, Action.DENY),
)
DEFAULT_ORDER = 100


def refs(values: list[str] | None, resolve: Callable[[str], str]) -> RefList:
    """Liste de références NIR à partir de membres PAN-OS (``any`` ou absence → « any »)."""
    if not values or values == [ANY]:
        any_ref: AnyRef = "any"
        return any_ref
    return tuple(resolve(value) for value in values)


def _profiles(state: ParseState, ctx: ContextBuilder, entry: Element) -> tuple[str, ...]:
    """Profils de sécurité : groupe de profils ou profils individuels par type."""
    walker = state.walker
    setting = walker.child(entry, "profile-setting")
    if setting is None:
        return ()
    found = [ctx.profile_ref("group", m) for m in walker.members(setting, "group") or ()]
    profiles = walker.child(setting, "profiles")
    if profiles is not None:
        for profile_type in [str(node.tag) for node in profiles]:
            members = walker.members(profiles, profile_type) or ()
            found.extend(ctx.profile_ref(profile_type, m) for m in members)
    return tuple(found)


def _services(
    state: ParseState, ctx: ContextBuilder, entry: Element, extensions: dict[str, JsonValue]
) -> RefList:
    """Services d'une règle ; ``application-default`` est conservé en extension et signalé."""
    values = state.walker.members(entry, "service")
    if values == [APPLICATION_DEFAULT]:
        extensions[EXT_SERVICE] = APPLICATION_DEFAULT
        return "any"
    return refs(values, ctx.service_ref)


def _log(state: ParseState, entry: Element, extensions: dict[str, JsonValue]) -> LogSetting:
    """Journalisation ; ``<log-end>`` absent vaut « oui » (valeur par défaut de PAN-OS)."""
    at_end = state.walker.flag(entry, "log-end")
    if at_end is None:
        extensions[EXT_LOG_END_DEFAULT] = True
        at_end = True
    return LogSetting(at_start=bool(state.walker.flag(entry, "log-start")), at_end=at_end)


def _schedule(state: ParseState, ctx: ContextBuilder, entry: Element) -> str | None:
    """Plage horaire de la règle ; un nom inconnu reste conservé tel quel et est signalé."""
    name = state.walker.text(entry, "schedule")
    if not name:
        return None
    found = ctx.schedule_names.get(name)
    if found is None:
        node = entry.find("schedule")
        if node is not None:
            state.walker.release(node)
        state.issue(
            Severity.WARNING,
            "rule.schedule",
            f"Plage horaire « {name} » introuvable : conservée telle quelle, non modélisée.",
        )
    return found


def _rule_type(state: ParseState, entry: Element) -> RuleType:
    """Portée de la règle ; une valeur inconnue reste un élément non interprété."""
    node = Walker.single(entry, "rule-type")
    raw = (node.text or "").strip() if node is not None and not node.attrib else ""
    if raw not in RuleType:
        return RuleType.UNIVERSAL
    state.walker.text(entry, "rule-type")
    return RuleType(raw)


def _hip(state: ParseState, entry: Element, tag: str) -> tuple[str, ...]:
    """Profils d'état du poste ; « any » et l'absence valent « tous »."""
    values = state.walker.members(entry, tag) or []
    return () if values == [ANY] else tuple(values)


def _log_profile(state: ParseState, ctx: ContextBuilder, entry: Element) -> str | None:
    """Profil de transfert des logs de la règle."""
    name = state.walker.text(entry, "log-setting")
    return ctx.log_profile_ref(name) if name else None


def unmodeled(state: ParseState, entry: Element, rule_id: str) -> tuple[str, ...]:
    """Éléments de la règle que rien n'a lus, et signalement.

    Ils peuvent restreindre le trafic couvert : toute conclusion sur ce trafic est douteuse.
    """
    found = sorted({str(c.tag) for c in state.walker.unread(entry)} - NEUTRAL_RULE_TAGS)
    if found:
        state.issue(
            Severity.WARNING,
            "rule.unmodeled",
            f"Règle « {entry.get('name')} » : {', '.join(found)} conservé(s) tel(s) quel(s), non "
            "interprété(s) ; le trafic couvert est indéterminé.",
            rule_id,
        )
    return tuple(found)


def _readable_text(entry: Element, tag: str) -> bool:
    """Vrai si ``tag`` est absent, ou unique, sans attribut ni enfant, et non vide."""
    found = entry.findall(tag)
    if not found:
        return True
    node = found[0]
    return len(found) == 1 and not node.attrib and not len(node) and bool((node.text or "").strip())


def incomplete(
    state: ParseState,
    entry: Element,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
    optional_text: tuple[str, ...] = (),
) -> bool:
    """Vrai (et signalé comme bloquant) si un critère manque, est vide, répété ou illisible.

    La règle reste alors un bloc conservé à sa place : l'interpréter comme « any » élargirait
    silencieusement la politique.
    """
    missing = [
        tag
        for tag in required
        if not (Walker.readable_members(entry, tag) and entry.findall(f"{tag}/member"))
    ]
    missing.extend(
        tag
        for tag in optional
        if entry.find(tag) is not None and not Walker.readable_members(entry, tag)
    )
    missing.extend(tag for tag in optional_text if not _readable_text(entry, tag))
    if missing:
        state.issue(
            Severity.BLOCKING,
            "rule.incomplete",
            f"Règle « {entry.get('name')} » : critère {', '.join(missing)} absent ou illisible, "
            "règle non analysée.",
        )
    return bool(missing)


def parse_security_rule(
    state: ParseState, ctx: ContextBuilder, entry: Element, rulebase_id: str
) -> SecurityRule | None:
    """Une règle de sécurité, ou ``None`` si elle est incomplète ou d'action inconnue."""
    walker = state.walker
    if incomplete(state, entry, REQUIRED_SECURITY, OPTIONAL_SECURITY):
        walker.release(entry)
        return None
    raw_action = walker.text(entry, "action") or ""
    if raw_action not in ACTIONS:
        walker.release(entry)
        state.issue(
            Severity.BLOCKING,
            "rule.action",
            f"Règle « {entry.get('name')} » : action « {raw_action} » inconnue, non analysée.",
        )
        return None
    action = ACTIONS[raw_action]
    extensions: dict[str, JsonValue] = {}
    if raw_action != action.value:
        extensions[EXT_ACTION] = raw_action
    services = _services(state, ctx, entry, extensions)
    log = _log(state, entry, extensions)
    schedule_id = _schedule(state, ctx, entry)
    fields = common_fields(state, entry, extensions)
    rule_id = make_id("rule", rulebase_id, fields["name"])
    if extensions.get(EXT_SERVICE) == APPLICATION_DEFAULT:
        state.issue(
            Severity.WARNING,
            "rule.application-default",
            "Service « application-default » : les ports par défaut des applications ne sont "
            "pas modélisés ; la règle est analysée comme « any » port.",
            rule_id,
        )
    return SecurityRule(
        id=rule_id,
        enabled=not walker.flag(entry, "disabled"),
        action=action,
        source_zones=refs(walker.members(entry, "from"), ctx.zone_ref),
        destination_zones=refs(walker.members(entry, "to"), ctx.zone_ref),
        sources=refs(walker.members(entry, "source"), ctx.address_ref),
        destinations=refs(walker.members(entry, "destination"), ctx.address_ref),
        negate_source=bool(walker.flag(entry, "negate-source")),
        negate_destination=bool(walker.flag(entry, "negate-destination")),
        services=services,
        applications=refs(walker.members(entry, "application"), ctx.application_ref),
        users=refs(walker.members(entry, "source-user"), ctx.user_ref),
        schedule_id=schedule_id,
        profile_ids=_profiles(state, ctx, entry),
        log=log,
        rule_type=_rule_type(state, entry),
        application_default=extensions.get(EXT_SERVICE) == APPLICATION_DEFAULT,
        url_categories=refs(walker.members(entry, "category"), ctx.url_ref),
        source_hip=_hip(state, entry, "source-hip"),
        destination_hip=_hip(state, entry, "destination-hip"),
        log_profile_id=_log_profile(state, ctx, entry),
        unmodeled=unmodeled(state, entry, rule_id),  # en dernier : ce que rien n'a lu
        **fields,
    )


def _staged[R: (SecurityRule, NatRule)](
    state: ParseState,
    ctx: ContextBuilder,
    sections: list[tuple[Element, str, Stage]],
    section: str,
    parse: Callable[[ParseState, ContextBuilder, Element, str], R | None],
) -> list[R]:
    """Règles de plusieurs bases dans l'ordre d'évaluation, avec leur étape."""
    walker = state.walker
    kind = "rulebase" if section == "security" else "nat_rulebase"
    rulebase_id = make_id(kind, ctx.context_id, section)
    rules: list[R] = []
    for index, (container, tag, stage) in enumerate(sections):
        base = walker.path(container, tag, section)
        seed = rulebase_id if stage is Stage.MAIN else f"{rulebase_id}/{index}/{stage.value}"
        for entry in walker.entries(base, "rules", attributes=True):
            rule = parse(state, ctx, entry, seed)
            if rule is not None:
                rules.append(rule.model_copy(update={"stage": stage}))
    return rules


def evaluation_order(vsys: Element, pushed: list[Element]) -> list[tuple[Element, str, Stage]]:
    """Bases de règles d'un pare-feu : pré-règles poussées, règles locales, post-règles poussées.

    ``pushed`` va du niveau commun au niveau propre au vsys ; les post-règles suivent l'ordre
    inverse.
    """
    return [
        *((layer, "pre-rulebase", Stage.PRE) for layer in pushed),
        (vsys, "rulebase", Stage.MAIN),
        *((layer, "post-rulebase", Stage.POST) for layer in reversed(pushed)),
    ]


def parse_security(
    state: ParseState, ctx: ContextBuilder, vsys: Element, pushed: list[Element]
) -> None:
    """Politique de sécurité du vsys : règles poussées, locales, et règles par défaut."""
    sections = evaluation_order(vsys, pushed)
    add_security_rulebase(ctx, _staged(state, ctx, sections, "security", parse_security_rule))
    post = [DefaultSource(state, layer, "post-rulebase") for layer in reversed(pushed)]
    parse_default_rules(ctx, [DefaultSource(state, vsys, "rulebase"), *post])


def add_security_rulebase(ctx: ContextBuilder, rules: list[SecurityRule]) -> str:
    """Ajoute au contexte la base de sécurité effective et retourne son identifiant."""
    rulebase_id = make_id("rulebase", ctx.context_id, "security")
    ctx.rulebases.append(
        Rulebase(
            id=rulebase_id,
            name="security",
            rules=tuple(rules),
            vendor_extensions={EXT_INTRAZONE_KEY: EXT_INTRAZONE},
        )
    )
    return rulebase_id


@dataclass(frozen=True, slots=True)
class DefaultSource:
    """Endroit où les règles par défaut peuvent être redéfinies.

    Attributes:
        state: état d'analyse du fichier porteur.
        container: vsys, ``<shared>`` ou device group.
        tag: balise de sa base de règles.
    """

    state: ParseState
    container: Element
    tag: str


def parse_default_rules(ctx: ContextBuilder, sources: list[DefaultSource]) -> None:
    """Règles par défaut du contexte, redéfinies par le premier conteneur qui les cite.

    Args:
        ctx: contexte en construction.
        sources: conteneurs possibles, du plus au moins prioritaire.
    """
    overrides: dict[str, tuple[ParseState, Element]] = {}
    for source in sources:
        rules = source.container.find(f"{source.tag}/default-security-rules/rules")
        for entry in rules.findall("entry") if rules is not None else ():
            overrides.setdefault(entry.get("name", ""), (source.state, entry))
    rulebase_id = make_id("rulebase", ctx.context_id, "default")
    ctx.rulebases.append(
        Rulebase(
            id=rulebase_id,
            name="default",
            stage=Stage.DEFAULT,
            order=DEFAULT_ORDER,
            rules=tuple(
                _default_rule(ctx, rulebase_id, default, overrides.get(default[0]))
                for default in DEFAULT_RULES
            ),
        )
    )
    ctx.state.issue(
        Severity.INFO,
        "rulebase.intrazone-default",
        f"vsys « {ctx.name} » : sans règle applicable, le trafic suit les règles par défaut "
        "« intrazone-default » puis « interzone-default ».",
        rulebase_id,
    )


def _default_rule(
    ctx: ContextBuilder,
    rulebase_id: str,
    default: tuple[str, RuleType, Action],
    override: tuple[ParseState, Element] | None,
) -> SecurityRule:
    """Règle par défaut : celle de PAN-OS, ou sa redéfinition.

    Une redéfinition illisible reste un bloc conservé ; la règle est alors marquée non interprétée.
    """
    name, rule_type, action = default
    rule = SecurityRule(
        id=make_id("rule", rulebase_id, name),
        name=name,
        rule_type=rule_type,
        stage=Stage.DEFAULT,
        action=action,
        origin=Origin(level=OriginLevel.PREDEFINED),
        vendor_extensions={EXT_PREDEFINED: True},
    )
    if override is None:
        return rule
    state, entry = override
    raw_action = (entry.findtext("action") or action.value).strip()
    readable = raw_action in ACTIONS and len(entry.findall("action")) <= 1
    if not readable or not unique(entry) or set(entry.attrib) - {"name", "uuid"}:
        state.issue(
            Severity.BLOCKING,
            "rule.default",
            f"Règle par défaut « {name} » : redéfinition illisible, effet inconnu.",
            rule.id,
        )
        return rule.model_copy(update={"unmodeled": ("default-security-rules",)})
    walker = state.walker
    for node in reversed([entry, *entry.iterancestors()]):
        walker.visit(node)
    walker.text(entry, "action")
    extensions: dict[str, JsonValue] = {EXT_OVERRIDDEN: True, EXT_ACTION: raw_action}
    fields = common_fields(state, entry, extensions)
    return SecurityRule(
        id=rule.id,
        rule_type=rule_type,
        stage=Stage.DEFAULT,
        action=ACTIONS[raw_action],
        log=LogSetting(
            at_start=bool(walker.flag(entry, "log-start")),
            at_end=bool(walker.flag(entry, "log-end")),  # non journalisées par défaut
        ),
        profile_ids=_profiles(state, ctx, entry),
        log_profile_id=_log_profile(state, ctx, entry),
        unmodeled=unmodeled(state, entry, rule.id),
        **fields,
    )


def _single_member(state: ParseState, node: Element) -> str | None:
    """Unique membre de ``translated-address`` (liste), sinon ``None``."""
    found = node.find("translated-address")
    members = found.findall("member") if found is not None else []
    if len(members) != 1:
        return None
    values = state.walker.members(node, "translated-address") or []
    return values[0] if values else None


def _source_translation(
    state: ParseState, entry: Element, extensions: dict[str, JsonValue]
) -> tuple[NatType | None, str | None]:
    """Nature et adresse de la traduction source, si elle est représentable dans le NIR."""
    walker = state.walker
    node = entry.find("source-translation")
    if node is None or len(node) != 1:
        return None, None
    form = node[0]
    tag = str(form.tag)
    address: str | None = None
    if tag in {"dynamic-ip-and-port", "dynamic-ip"}:
        address = _single_member(state, form)
        nat_type = NatType.SOURCE if tag == "dynamic-ip-and-port" else NatType.DYNAMIC
    elif tag == "static-ip":
        single = Walker.single(form, "bi-directional")
        bidirectional = single is not None and (single.text or "").strip() == "yes"
        nat_type = NatType.BIDIRECTIONAL if bidirectional else NatType.STATIC
        address = walker.text(form, "translated-address") or None
        if address is not None:
            extensions[EXT_BIDIRECTIONAL] = bool(walker.flag(form, "bi-directional"))
    else:
        return NatType.SOURCE, None
    if address is not None:
        walker.visit(node)
        walker.visit(form)
        extensions[EXT_NAT_SOURCE] = tag
    return nat_type, address


def _destination_translation(state: ParseState, entry: Element) -> str | None:
    """Adresse de traduction de destination (``translated-address``)."""
    node = state.walker.child(entry, "destination-translation")
    if node is None:
        return None
    address = state.walker.text(node, "translated-address")
    if not address:
        found = node.find("translated-address")
        if found is not None:
            state.walker.release(found)  # valeur vide : conservée telle quelle
        return None
    return address


def parse_nat_rule(
    state: ParseState, ctx: ContextBuilder, entry: Element, rulebase_id: str
) -> NatRule | None:
    """Une règle NAT ; les formes non représentables restent conservées et signalées."""
    walker = state.walker
    if incomplete(state, entry, REQUIRED_NAT, optional_text=OPTIONAL_NAT_TEXT):
        walker.release(entry)
        return None
    extensions: dict[str, JsonValue] = {}
    nat_type, source = _source_translation(state, entry, extensions)
    destination = _destination_translation(state, entry)
    if nat_type is None:
        nat_type = NatType.DESTINATION if destination is not None else NatType.STATIC
        if destination is None:
            extensions[EXT_NO_TRANSLATION] = True
    service = walker.text(entry, "service")
    fields = common_fields(state, entry, extensions)
    rule_id = make_id("nat_rule", rulebase_id, fields["name"])
    disabled = bool(walker.flag(entry, "disabled"))
    _report_nat_leftovers(state, entry, rule_id, source)
    return NatRule(
        id=rule_id,
        enabled=not disabled,
        unmodeled=tuple(
            sorted({str(c.tag) for c in walker.unread(entry, NAT_TAGS)} - NEUTRAL_RULE_TAGS)
        ),
        nat_type=nat_type,
        source_zones=refs(walker.members(entry, "from"), ctx.zone_ref),
        destination_zones=refs(walker.members(entry, "to"), ctx.zone_ref),
        original_sources=refs(walker.members(entry, "source"), ctx.address_ref),
        original_destinations=refs(walker.members(entry, "destination"), ctx.address_ref),
        original_services=refs([service] if service else None, ctx.service_ref),
        translated_source_id=ctx.address_ref(source) if source else None,
        translated_destination_id=ctx.address_ref(destination) if destination else None,
        **fields,
    )


def _report_nat_leftovers(
    state: ParseState, entry: Element, rule_id: str, source: str | None
) -> None:
    """Signale les traductions conservées telles quelles faute d'équivalent NIR."""
    if entry.find("source-translation") is not None and source is None:
        state.issue(
            Severity.WARNING,
            "nat.source-translation",
            "Traduction source non représentable (adresse d'interface ou plusieurs adresses) : "
            "conservée telle quelle, non analysée.",
            rule_id,
        )
    for path in ("destination-translation/translated-port", "dynamic-destination-translation"):
        if entry.find(path) is not None:
            state.issue(
                Severity.WARNING,
                "nat.destination-translation",
                f"Élément « {path} » conservé tel quel, non modélisé.",
                rule_id,
            )


def parse_nat(state: ParseState, ctx: ContextBuilder, vsys: Element, pushed: list[Element]) -> None:
    """Politique NAT du vsys (évaluée avant la politique de sécurité)."""
    rules = _staged(state, ctx, evaluation_order(vsys, pushed), "nat", parse_nat_rule)
    add_nat_rulebase(ctx, rules)


def add_nat_rulebase(ctx: ContextBuilder, rules: list[NatRule]) -> None:
    """Ajoute au contexte la base NAT effective."""
    ctx.nat_rulebases.append(
        NatRulebase(
            id=make_id("nat_rulebase", ctx.context_id, "nat"),
            name="nat",
            evaluation=NatEvaluation.BEFORE_POLICY,
            rules=tuple(rules),
        )
    )
