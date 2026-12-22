"""Politique effective d'une passerelle Check Point (ADR-0017).

Un paquet de politique enchaîne des **couches ordonnées** : un trafic doit être accepté par
chacune. Chaque couche ordonnée devient une base de règles du NIR. Les **couches en ligne**
(« Apply Layer ») y sont mises à plat à la place de leur règle parente, et les règles d'un domaine
à la place de leur emplacement (« place-holder ») dans la couche globale. Les règles qui ne
s'installent pas sur la passerelle (colonne « Install On ») sont écartées de sa politique.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Final

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.model.objects import RefList
from fwaudit.model.policy import (
    Action,
    AddressSpace,
    LogSetting,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.checkpoint.bag import Layer, Row, kind_of
from fwaudit.parsers.checkpoint.builder import ContextBuilder
from fwaudit.parsers.checkpoint.columns import ColumnReader, Columns, constant_name
from fwaudit.parsers.checkpoint.objects import ObjectConverter, is_any
from fwaudit.vendors.checkpoint import (
    ACCEPT,
    ANY,
    APPLY_LAYER,
    CONSTANT_TYPES,
    DROP,
    EXT_ACTION,
    EXT_APPROXIMATED,
    EXT_COMPLEMENTARY,
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_INLINE,
    EXT_LAYER,
    EXT_LAYERS,
    EXT_OWN,
    EXT_PARENTS,
    EXT_POSITION,
    EXT_SECTION,
    EXT_SETTINGS,
    EXT_UID,
    EXT_UNNAMED,
    EXT_UNREACHABLE,
    GROUP_TYPE,
    ORIGINAL,
    PLACE_HOLDER,
    POLICY_TARGETS,
    REJECT,
    TRACK_NONE,
    VOLATILE_KEYS,
    Json,
    criteria_digest,
)

MAX_RULES: Final = 100_000
MAX_INLINE_DEPTH: Final = 16
_ACTIONS: Final = {ACCEPT: Action.ALLOW, DROP: Action.DENY, REJECT: Action.REJECT}
# Actions qui laissent passer le trafic après une interaction avec l'utilisateur.
_CONDITIONAL_ACCEPT: Final = frozenset({"Ask", "Inform", "User Auth", "Client Auth"})
_LIST_COLUMNS: Final = ("source", "destination", "service", "time", "vpn", "content", "install-on")
_OWN_KEYS: Final = (
    "source",
    "destination",
    "service",
    "time",
    "source-negate",
    "destination-negate",
    "enabled",
)
_MODELED: Final = frozenset({"uid", "type", "name", "comments", "action", *_OWN_KEYS})
_NAT_COLUMNS: Final = (
    "original-source",
    "original-destination",
    "original-service",
    "translated-source",
    "translated-destination",
    "translated-service",
)
_NAT_MODELED: Final = frozenset({"uid", "type", "name", "comments", "enabled", *_NAT_COLUMNS})


@dataclass
class Usage:
    """Couches et règles reprises dans au moins une politique."""

    layers: set[str] = field(default_factory=set)
    rows: set[tuple[str, str]] = field(default_factory=set)


@dataclass(frozen=True)
class Scope:
    """Position dans le parcours des couches.

    Attributes:
        parent: critères cumulés des règles parentes.
        chain: identifiants des règles parentes.
        layers: couches en cours de parcours (détection de cycle).
        enabled: toutes les règles parentes sont actives.
        nested: couches du domaine à insérer à l'emplacement prévu par la couche globale.
    """

    parent: Columns | None = None
    chain: tuple[str, ...] = ()
    layers: tuple[str, ...] = ()
    enabled: bool = True
    nested: tuple[Layer, ...] = ()


@dataclass
class PolicyBuilder:
    """Construit les bases de règles d'une passerelle (ou d'un paquet sans passerelle)."""

    ctx: ContextBuilder
    objects: ObjectConverter
    usage: Usage
    gateway_ids: frozenset[str] | None
    order: int = 0
    rules: list[SecurityRule] = field(default_factory=list)
    parents: list[JsonValue] = field(default_factory=list)
    layer_meta: dict[str, JsonValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Prépare le lecteur de colonnes."""
        self.columns = ColumnReader(self.ctx, self.objects)

    # --- Politique d'accès ---------------------------------------------------------------------

    def access(self, layers: list[Layer]) -> None:
        """Une base de règles par couche ordonnée."""
        pending = list(layers)
        while pending:
            layer = pending.pop(0)
            nested: tuple[Layer, ...] = ()
            if any(kind_of(row.rule) == PLACE_HOLDER for row in layer.rows) and pending:
                nested = (pending.pop(0),)
            self.rules = []
            self._walk(layer, Scope(nested=nested))
            self._append(layer)
        if self.order > 1:
            self.ctx.state.issue(
                Severity.INFO,
                "policy.ordered_layers",
                "Politique à plusieurs couches ordonnées : un trafic doit être accepté par "
                "chacune ; elles sont auditées séparément.",
            )
        self.ctx.extensions[EXT_LAYERS] = self.layer_meta
        self.ctx.extensions[EXT_PARENTS] = self.parents

    def _append(self, layer: Layer) -> None:
        extensions: dict[str, JsonValue] = {EXT_LAYER: layer.uid}
        if self.order:
            extensions[EXT_COMPLEMENTARY] = True
        self.ctx.rulebases.append(
            Rulebase(
                id=self.ctx.make("rulebase", str(self.order), layer.uid),
                name=layer.name,
                order=self.order,
                implicit_action=_implicit_action(layer),
                rules=tuple(self.rules),
                source_ref=self.ctx.state.source(),
                vendor_extensions=extensions,
            )
        )
        self.order += 1

    def _walk(self, layer: Layer, scope: Scope) -> None:
        """Ajoute les règles d'une couche, restreintes par ``scope``."""
        self.usage.layers.add(layer.uid)
        self.layer_meta[layer.uid] = {**layer.meta, "name": layer.name, "domain": layer.domain}
        scope = replace(scope, layers=(*scope.layers, layer.uid))
        for row in layer.rows:
            if len(self.rules) > MAX_RULES:
                msg = f"politique trop étendue : plus de {MAX_RULES} règles une fois mise à plat"
                raise ValidationError(msg)
            rule = clean_rule(self.ctx, row.rule)
            if kind_of(rule) == PLACE_HOLDER:
                self._place_holder(layer, row, rule, scope)
            elif self.installed(rule):
                self.usage.rows.add((layer.uid, row.uid))
                if rule.get("action") == APPLY_LAYER:
                    self._inline(layer, row, rule, scope)
                else:
                    self._rule(layer, row, rule, scope)

    def _keep_parent(self, layer: Layer, row: Row, rule: Json) -> None:
        """Conserve une règle sans équivalent dans le NIR, pour l'export."""
        entry = parent_entry(layer.uid, row, rule)
        if entry not in self.parents:
            self.parents.append(entry)

    def _place_holder(self, layer: Layer, row: Row, rule: Json, scope: Scope) -> None:
        self.usage.rows.add((layer.uid, row.uid))
        self._keep_parent(layer, row, rule)
        for nested in scope.nested:
            if nested.uid not in scope.layers:
                self._walk(nested, replace(scope, nested=()))

    def _inline(self, layer: Layer, row: Row, rule: Json, scope: Scope) -> None:
        """Remplace une règle « Apply Layer » par les règles de sa couche en ligne."""
        reference = rule.get("inline-layer")
        inline = self.ctx.state.bag.layers.get(str(reference))
        too_deep = len(scope.layers) > MAX_INLINE_DEPTH
        if inline is None or inline.uid in scope.layers or too_deep:
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.inline_layer",
                f"Règle « {self._name(row, rule)} » : couche en ligne absente de l'export, "
                "circulaire ou trop imbriquée. Le trafic concerné est supposé refusé.",
            )
            self._rule(layer, row, rule, scope)
            return
        self._keep_parent(layer, row, rule)
        columns = self._restricted(rule, scope)
        enabled = scope.enabled and rule.get("enabled") is not False
        inner = Scope(columns, (*scope.chain, row.uid), scope.layers, enabled)
        start = len(self.rules)
        self._walk(inline, inner)
        if not self._ends_with_cleanup(inline, start):
            self._implicit_cleanup(inline, inner, self._name(row, rule))

    def _ends_with_cleanup(self, layer: Layer, start: int) -> bool:
        """Vrai si une règle active de la couche retient déjà tout le trafic restant."""
        own = {rule.vendor_extensions.get(EXT_UID): rule for rule in self.rules[start:]}
        for row in layer.rows:
            rule = own.get(row.uid)
            if rule is None or row.rule.get("enabled") is False:
                continue
            if self.columns.read(clean_rule(self.ctx, row.rule)).matches_all:
                return True
        return False

    def _implicit_cleanup(self, layer: Layer, scope: Scope, parent_name: str) -> None:
        """Action implicite de fin de couche en ligne, limitée au trafic de la règle parente."""
        self.rules.append(
            SecurityRule(
                id=self.ctx.make("rule", str(self.order), *scope.chain, "implicit"),
                name=f"{parent_name} — action implicite"[:1024],
                enabled=scope.enabled and not (scope.parent or Columns()).unreachable,
                action=_implicit_action(layer),
                comment=f"Action implicite de la couche en ligne « {layer.name} » (non modifiable "
                "ici, ajoutée par l'analyse).",
                vendor_extensions={
                    EXT_IMPLICIT: True,
                    EXT_LAYER: layer.uid,
                    **_approximation(scope.parent or Columns()),
                },
                **_criteria(scope.parent or Columns()),
            )
        )

    def _restricted(self, rule: Json, scope: Scope) -> Columns:
        columns = self.columns.read(rule)
        return columns if scope.parent is None else self.columns.restrict(scope.parent, columns)

    def _name(self, row: Row, rule: Json) -> str:
        name = rule.get("name")
        if isinstance(name, str) and name:
            return name[:1024]
        return f"Règle {rule.get('rule-number', row.position + 1)}"[:1024]

    def _rule(self, layer: Layer, row: Row, rule: Json, scope: Scope) -> None:
        columns = self._restricted(rule, scope)
        name = self._name(row, rule)
        action, raw_action = self._action(name, rule)
        extensions = self._extensions(layer, row, rule, scope)
        extensions.update(_approximation(columns))
        if raw_action:
            extensions[EXT_ACTION] = raw_action
        if columns.unreachable:
            extensions[EXT_UNREACHABLE] = True
        enabled = rule.get("enabled") is not False and scope.enabled and not columns.unreachable
        result = SecurityRule(
            id=self.ctx.make("rule", str(self.order), *scope.chain, layer.uid, row.uid),
            name=name,
            enabled=enabled,
            action=action,
            log=LogSetting(at_end=is_logged(rule)),
            address_space=AddressSpace.PRE_NAT,
            comment=_comment(rule),
            source_ref=self.ctx.state.source(),
            vendor_extensions=extensions,
            **_criteria(columns),
        )
        if scope.chain or columns.notes:  # colonnes d'origine non déductibles du NIR
            own: Json = {key: rule[key] for key in _OWN_KEYS if key in rule}
            result.vendor_extensions[EXT_OWN] = own
            result.vendor_extensions[EXT_DIGEST] = criteria_digest(result)
        self.rules.append(result)
        self._report(name, columns, result.id)

    def _extensions(self, layer: Layer, row: Row, rule: Json, scope: Scope) -> dict[str, JsonValue]:
        extensions = row_extensions(layer.uid, row, rule, _MODELED)
        if scope.chain:
            chain: list[JsonValue] = [str(uid) for uid in scope.chain]
            extensions[EXT_INLINE] = chain
        return extensions

    def _action(self, name: str, rule: Json) -> tuple[Action, str | None]:
        """Action NIR, et action d'origine si elle n'a pas d'équivalent exact."""
        raw = str(rule.get("action", ""))
        if raw in _ACTIONS:
            return _ACTIONS[raw], None
        if raw in _CONDITIONAL_ACCEPT:
            return Action.ALLOW, raw
        if raw != APPLY_LAYER:
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.action",
                f"Règle « {name} » : action « {raw or 'absente'} » inconnue, lue comme un refus.",
            )
        return Action.DENY, raw

    def _report(self, name: str, columns: Columns, element_id: str) -> None:
        """Signale les critères qui ne sont pas représentés exactement."""
        exact = {"vpn", "content", "application-services"}
        blocking = sorted(set(columns.notes) - exact)
        if blocking:
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.approximated",
                f"Règle « {name} » : critère non représentable exactement "
                f"({', '.join(blocking)}) ; ne pas convertir sans revue.",
                element_id,
            )
        if columns.unreachable:
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.unreachable",
                f"Règle « {name} » : aucun trafic commun avec sa règle parente ; elle ne peut "
                "jamais s'appliquer et figure comme désactivée.",
                element_id,
            )
        if set(columns.notes) & {"vpn", "content"}:
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.restriction",
                f"Règle « {name} » : limitée par sa colonne VPN ou Contenu, non modélisée.",
                element_id,
            )

    # --- Installation --------------------------------------------------------------------------

    def installed(self, rule: Json) -> bool:
        """Vrai si la règle s'installe sur la passerelle (colonne « Install On »)."""
        if self.gateway_ids is None:
            return True
        items = self.columns.references(rule.get("install-on"))
        return items is None or any(self._targets(item, 0) for item in items)

    def _targets(self, raw: object, depth: int) -> bool:
        if raw == POLICY_TARGETS or self.gateway_ids is None:
            return True
        item = self.ctx.state.bag.resolve(raw, self.ctx.domain)
        if item is None:
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.install_on",
                f"Cible d'installation inconnue ({str(raw)[:200]}) : la règle est conservée.",
            )
            return True
        if item["uid"] in self.gateway_ids or item["name"] == POLICY_TARGETS:
            return True
        members = item.get("members") if kind_of(item) == GROUP_TYPE else None
        if not isinstance(members, list) or depth > MAX_INLINE_DEPTH:
            return False
        return any(self._targets(member, depth + 1) for member in members)

    # --- NAT -----------------------------------------------------------------------------------

    def nat(self, layer: Layer, package_uid: str) -> None:
        """Base NAT du paquet, évaluée après la politique (règles écrites avant traduction)."""
        self.usage.layers.add(layer.uid)
        rules = []
        for row in layer.rows:
            rule = clean_rule(self.ctx, row.rule)
            if self.installed(rule):
                self.usage.rows.add((layer.uid, row.uid))
                rules.append(self._nat_rule(layer, row, rule))
        meta = {**layer.meta, "package": package_uid, "domain": layer.domain}
        self.ctx.nat_rulebases.append(
            NatRulebase(
                id=self.ctx.make("nat_rulebase", layer.uid),
                name=layer.name,
                evaluation=NatEvaluation.AFTER_POLICY,
                rules=tuple(rules),
                source_ref=self.ctx.state.source(),
                vendor_extensions={EXT_LAYER: layer.uid, EXT_SETTINGS: meta},
            )
        )

    def _nat_rule(self, layer: Layer, row: Row, rule: Json) -> NatRule:
        translated = {
            key: self._translated(rule.get(f"translated-{key}"), service=key == "service")
            for key in ("source", "destination", "service")
        }
        return NatRule(
            id=self.ctx.make("nat_rule", layer.uid, row.uid),
            name=self._name(row, rule),
            enabled=rule.get("enabled") is not False,
            nat_type=_nat_type(rule, translated),
            original_sources=self._original(rule.get("original-source")),
            original_destinations=self._original(rule.get("original-destination")),
            original_services=self._original(rule.get("original-service"), service=True),
            translated_source_id=translated["source"],
            translated_destination_id=translated["destination"],
            translated_service_id=translated["service"],
            comment=_comment(rule),
            source_ref=self.ctx.state.source(),
            vendor_extensions=row_extensions(layer.uid, row, rule, _NAT_MODELED),
        )

    def _original(self, value: object, *, service: bool = False) -> RefList:
        items = self.columns.references(value)
        if items is None:
            return "any"
        convert = self.objects.service if service else self.objects.address
        return tuple(dict.fromkeys(convert(item) for item in items))

    def _translated(self, value: object, *, service: bool) -> str | None:
        if value in (None, "", ORIGINAL) or self.columns.references(value) is None:
            return None
        return self.objects.service(value) if service else self.objects.address(value)


# --- Fonctions communes ------------------------------------------------------------------------


def clean_rule(ctx: ContextBuilder, rule: Json) -> Json:
    """Règle débarrassée de l'affichage, où chaque référence est un identifiant ou une constante."""
    result = {key: item for key, item in rule.items() if key not in VOLATILE_KEYS}
    for key in _LIST_COLUMNS:
        if key in result:
            value = result[key]
            result[key] = [
                _plain(ctx, item) for item in (value if isinstance(value, list) else [value])
            ]
    for key in (*_NAT_COLUMNS, "method"):
        if key in result:
            result[key] = _plain(ctx, result[key])
    if "action" in result:
        result["action"] = constant_name(ctx, result["action"])
    if "inline-layer" in result:
        result["inline-layer"] = _layer_uid(ctx, result["inline-layer"])
    if "track" in result:
        track = result["track"]
        details = dict(track) if isinstance(track, dict) and "type" in track else {"type": track}
        if isinstance(track, dict) and "uid" in track:
            details = {"type": track}
        result["track"] = {**details, "type": constant_name(ctx, details["type"])}
    return result


def _plain(ctx: ContextBuilder, value: object) -> Any:
    """Identifiant d'un objet, nom d'une constante, ou valeur telle quelle si elle est inconnue."""
    item = ctx.state.bag.resolve(value, ctx.domain)
    if is_any(item, value):
        return ANY
    if item is not None:
        return item["name"] if kind_of(item) in CONSTANT_TYPES else item["uid"]
    if isinstance(value, dict):
        return value.get("name") or value.get("uid") or value
    return value


def _layer_uid(ctx: ContextBuilder, value: object) -> str:
    """Identifiant d'une couche donnée par identifiant, nom ou objet."""
    if isinstance(value, dict):
        value = value.get("uid") or value.get("name")
    layers = ctx.state.bag.layers
    if isinstance(value, str) and value not in layers:
        found = [layer for layer in layers.values() if layer.name == value]
        found.sort(key=lambda layer: layer.domain != ctx.domain)
        if found:
            return found[0].uid
    return str(value)


def parent_entry(layer_uid: str, row: Row, rule: Json) -> dict[str, JsonValue]:
    """Règle conservée en entier, avec sa place dans sa couche."""
    entry: dict[str, JsonValue] = {"layer": layer_uid, "position": row.position, "rule": rule}
    if row.section is not None:
        section: list[JsonValue] = [str(value) for value in row.section]
        entry["section"] = section
    return entry


def row_extensions(
    layer_uid: str, row: Row, rule: Mapping[str, Any], modeled: frozenset[str]
) -> dict[str, JsonValue]:
    """Identité, place et attributs non modélisés d'une règle."""
    extensions: dict[str, JsonValue] = {
        EXT_UID: row.uid,
        EXT_LAYER: layer_uid,
        EXT_POSITION: row.position,
    }
    if row.section is not None:
        section: list[JsonValue] = [str(value) for value in row.section]
        extensions[EXT_SECTION] = section
    if not rule.get("name") or not isinstance(rule["name"], str):
        extensions[EXT_UNNAMED] = True
    settings = {key: item for key, item in rule.items() if key not in modeled}
    if settings:
        extensions[EXT_SETTINGS] = settings
    return extensions


def is_logged(rule: Mapping[str, Any]) -> bool:
    """Vrai si la règle journalise (colonne « Track » différente de « None »)."""
    track = rule.get("track")
    kind = track.get("type") if isinstance(track, dict) else None
    return kind not in (None, "", TRACK_NONE)


def _comment(rule: Mapping[str, Any]) -> str | None:
    comment = rule.get("comments")
    return comment if isinstance(comment, str) and comment else None


def _implicit_action(layer: Layer) -> Action:
    """Action implicite de fin de couche (refus par défaut)."""
    raw = str(layer.meta.get("implicit-cleanup-action", "drop")).lower()
    return Action.ALLOW if raw == "accept" else Action.DENY


def _criteria(columns: Columns) -> dict[str, Any]:
    """Champs NIR d'une règle de sécurité."""
    return {
        "source_zones": columns.source.zones,
        "destination_zones": columns.destination.zones,
        "sources": columns.source.addresses,
        "destinations": columns.destination.addresses,
        "negate_source": columns.source.negated,
        "negate_destination": columns.destination.negated,
        "users": columns.source.users,
        "services": columns.services,
        "applications": columns.applications,
        "schedule_id": columns.schedule,
    }


def _approximation(columns: Columns) -> dict[str, JsonValue]:
    if not columns.notes:
        return {}
    notes: list[JsonValue] = [str(note) for note in columns.notes]
    return {EXT_APPROXIMATED: notes}


def _nat_type(rule: Json, translated: Mapping[str, str | None]) -> NatType:
    if translated["destination"] and not translated["source"]:
        return NatType.DESTINATION
    if str(rule.get("method", "")).lower() == "hide":
        return NatType.DYNAMIC
    return NatType.STATIC
