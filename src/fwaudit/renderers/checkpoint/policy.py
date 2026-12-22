"""Rendu des couches d'accès et des bases NAT Check Point (ADR-0017).

Les passerelles d'un même paquet partagent ses couches : les règles relues dans chaque contexte sont
réunies par identifiant et remises à leur rang. Une règle issue d'une couche en ligne retrouve sa
couche et ses propres colonnes, sauf si elle a été modifiée depuis l'import.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import RefList
from fwaudit.model.policy import (
    Action,
    Context,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.report import Severity
from fwaudit.renderers.checkpoint.objects import ObjectWriter
from fwaudit.renderers.checkpoint.state import RenderState, settings_of, uid_of
from fwaudit.vendors.checkpoint import (
    ACCEPT,
    ACCESS_RULE,
    ACCESS_SECTION,
    ANY,
    DROP,
    EXT_ACTION,
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_LAYER,
    EXT_LAYERS,
    EXT_OWN,
    EXT_PARENTS,
    EXT_POSITION,
    EXT_SECTION,
    EXT_UNNAMED,
    NAT_RULE,
    NAT_SECTION,
    ORIGINAL,
    REJECT,
    TRACK_LOG,
    TRACK_NONE,
    Json,
    as_strings,
    criteria_digest,
    derived_uid,
)

_ACTIONS: Final = {Action.ALLOW: ACCEPT, Action.DENY: DROP, Action.REJECT: REJECT}
_CONDITIONAL: Final = frozenset({"Ask", "Inform", "User Auth", "Client Auth"})
SECTION_SIZE: Final = 2


@dataclass
class Entry:
    """Règle rendue, avec sa place : rang d'origine, puis ordre d'ajout."""

    key: tuple[int, int]
    section: list[str]
    rule: Json


@dataclass
class LayerDraft:
    """Couche en cours de reconstitution."""

    uid: str
    meta: Json
    is_nat: bool = False
    entries: dict[str, Entry] = field(default_factory=dict)
    last: int = -1

    def add(self, rule: Json, position: object, section: object, state: RenderState) -> None:
        """Ajoute une règle à son rang ; sans rang, juste après la dernière règle ajoutée."""
        uid = str(rule["uid"])
        known = self.entries.get(uid)
        if known is not None:
            self.last = known.key[0]
            if known.rule != rule:
                state.issue(
                    Severity.BLOCKING,
                    "rule.diverging",
                    f"Règle « {rule.get('name', uid)} » : versions différentes selon la passerelle "
                    "ou la règle parente ; seule la première est exportée.",
                )
            return
        if isinstance(position, int):
            self.last = position
            key = (position, 0)
        else:
            key = (self.last, len(self.entries) + 1)
        self.entries[uid] = Entry(key, as_strings(section), rule)

    def render(self) -> Json:
        """Couche au format ``show access-rulebase`` ou ``show nat-rulebase``."""
        items: list[Json] = []
        current: list[str] = []
        for entry in sorted(self.entries.values(), key=lambda item: item.key):
            if len(entry.section) != SECTION_SIZE:
                items.append(entry.rule)
                current = []
                continue
            if entry.section != current:
                current = entry.section
                kind = NAT_SECTION if self.is_nat else ACCESS_SECTION
                section = {"uid": current[0], "name": current[1], "type": kind, "rulebase": []}
                items.append(section)
            items[-1]["rulebase"].append(entry.rule)
        return {**self.meta, "uid": self.uid, "rulebase": items}


@dataclass
class PolicyWriter:
    """Réunit les couches de tous les contextes."""

    state: RenderState
    layers: dict[str, LayerDraft] = field(default_factory=dict)

    def draft(self, uid: str, meta: Json, *, is_nat: bool = False) -> LayerDraft:
        """Couche ``uid``, créée au besoin."""
        return self.layers.setdefault(uid, LayerDraft(uid, meta, is_nat))

    # --- Politique d'accès ---------------------------------------------------------------------

    def access(self, context: Context, writer: ObjectWriter) -> list[Json]:
        """Couches d'un contexte ; retourne les références des couches ordonnées."""
        extensions = context.vendor_extensions
        known = extensions.get(EXT_LAYERS)
        if not isinstance(known, dict):
            return self._foreign(context, writer)
        for uid, meta in known.items():
            self.draft(uid, dict(meta) if isinstance(meta, dict) else {})
        parents = extensions.get(EXT_PARENTS)
        for entry in parents if isinstance(parents, list) else []:
            self.preserved(entry)
        for draft in self.layers.values():
            draft.last = -1
        for rulebase in context.rulebases:
            self._rulebase(rulebase, writer)
        return []

    def preserved(self, entry: JsonValue) -> None:
        """Règle conservée en entier (parente d'une couche en ligne, règle non installée…)."""
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), dict):
            return
        draft = self.draft(str(entry.get("layer")), {}, is_nat=entry.get("nat") is True)
        draft.add(
            dict(entry["rule"]),  # type: ignore[arg-type]
            entry.get("position"),
            entry.get("section"),
            self.state,
        )

    def _rulebase(self, rulebase: Rulebase, writer: ObjectWriter) -> None:
        layer_uid = str(rulebase.vendor_extensions.get(EXT_LAYER, uid_of(rulebase)))
        layer = self.draft(layer_uid, {"name": rulebase.name})
        _set_implicit_action(layer, rulebase)
        for rule in rulebase.rules:
            if rule.vendor_extensions.get(EXT_IMPLICIT):
                continue  # action implicite d'une couche en ligne : portée par la couche
            uid = str(rule.vendor_extensions.get(EXT_LAYER, layer_uid))
            self.draft(uid, {}).add(
                self._rule(rule, writer),
                rule.vendor_extensions.get(EXT_POSITION),
                rule.vendor_extensions.get(EXT_SECTION),
                self.state,
            )

    def _foreign(self, context: Context, writer: ObjectWriter) -> list[Json]:
        """Politique d'un autre constructeur : une seule couche, bases mises bout à bout."""
        name = f"{context.name} Network"[:1024]
        uid = derived_uid("layer", context.id)
        layer = self.draft(uid, {"name": name})
        ordered = sorted(context.rulebases, key=lambda rb: (rb.stage.value != "pre", rb.order))
        for rulebase in ordered:
            _set_implicit_action(layer, rulebase)
            for rule in rulebase.rules:
                layer.add(self._rule(rule, writer), None, None, self.state)
        return [{"uid": uid, "name": name}]

    def _rule(self, rule: SecurityRule, writer: ObjectWriter) -> Json:
        extensions = rule.vendor_extensions
        result: Json = {**settings_of(extensions), "uid": uid_of(rule), "type": ACCESS_RULE}
        if not extensions.get(EXT_UNNAMED):
            result["name"] = rule.name
        if rule.comment:
            result["comments"] = rule.comment
        raw_action = extensions.get(EXT_ACTION)
        result["action"] = raw_action if _same_action(raw_action, rule) else _ACTIONS[rule.action]
        _set_track(result, rule)
        own = extensions.get(EXT_OWN)
        if isinstance(own, dict) and extensions.get(EXT_DIGEST) == criteria_digest(rule):
            result.update(own)
            return result
        result.update(
            enabled=rule.enabled,
            source=self._side(rule, writer, "source"),
            destination=self._side(rule, writer, "destination"),
            service=self._service(rule, writer),
        )
        if rule.schedule_id is not None:
            result["time"] = writer.times(rule.schedule_id)
        if rule.negate_source:
            result["source-negate"] = True
        if rule.negate_destination:
            result["destination-negate"] = True
        if rule.profile_ids:
            self.state.issue(
                Severity.LOSS,
                "profiles",
                f"Règle « {rule.name} » : profils de sécurité à recréer dans la politique Threat "
                "Prevention.",
                rule.id,
            )
        return result

    def _side(self, rule: SecurityRule, writer: ObjectWriter, side: str) -> list[str]:
        """Colonne source ou destination : zones, adresses **ou** rôles d'accès."""
        is_source = side == "source"
        zones = rule.source_zones if is_source else rule.destination_zones
        addresses = rule.sources if is_source else rule.destinations
        users: RefList = rule.users if is_source else "any"
        filled = [refs for refs in (addresses, users, zones) if refs != "any"]
        if len(filled) > 1:
            self.state.issue(
                Severity.BLOCKING if users != "any" else Severity.WARNING,
                "rule.combined",
                f"Règle « {rule.name} » : une colonne Check Point réunit ses objets par « ou » ; "
                "seules les adresses sont reprises, zones et identités sont à ajouter "
                "(rôle d'accès, couche en ligne).",
                rule.id,
            )
        return writer.references(filled[0]) if filled else [ANY]

    def _service(self, rule: SecurityRule, writer: ObjectWriter) -> list[str]:
        if rule.applications == "any":
            return writer.references(rule.services)
        if rule.services == "any":
            return writer.references(rule.applications)
        self.state.issue(
            Severity.BLOCKING,
            "rule.applications",
            f"Règle « {rule.name} » : services et applications ne se combinent pas par « et » "
            "dans une règle Check Point ; seuls les services sont repris.",
            rule.id,
        )
        return writer.references(rule.services)

    # --- NAT -----------------------------------------------------------------------------------

    def nat(self, context: Context, writer: ObjectWriter, package_uid: str) -> None:
        """Bases NAT d'un contexte, réunies dans celles de son paquet."""
        foreign = derived_uid("nat", context.id)
        for rulebase in context.nat_rulebases:
            layer_uid = rulebase.vendor_extensions.get(EXT_LAYER)
            meta = settings_of(rulebase.vendor_extensions)
            meta.update(name=rulebase.name, package=package_uid)
            layer = self.draft(str(layer_uid or foreign), meta, is_nat=True)
            layer.last = max((e.key[0] for e in layer.entries.values()), default=-1)
            layer.last = -1 if layer_uid else layer.last
            self._nat_rules(rulebase, layer, writer)

    def _nat_rules(self, rulebase: NatRulebase, layer: LayerDraft, writer: ObjectWriter) -> None:
        for rule in rulebase.rules:
            extensions = rule.vendor_extensions
            layer.add(
                self._nat_rule(rule, writer),
                extensions.get(EXT_POSITION),
                extensions.get(EXT_SECTION),
                self.state,
            )

    def _nat_rule(self, rule: NatRule, writer: ObjectWriter) -> Json:
        extensions = rule.vendor_extensions
        result: Json = {**settings_of(extensions), "uid": uid_of(rule), "type": NAT_RULE}
        if not extensions.get(EXT_UNNAMED):
            result["name"] = rule.name
        if rule.comment:
            result["comments"] = rule.comment
        if EXT_LAYER not in extensions:
            hides = rule.nat_type in {NatType.SOURCE, NatType.DYNAMIC}
            result["method"] = "hide" if hides else "static"
        if rule.source_zones != "any" or rule.destination_zones != "any":
            self.state.issue(
                Severity.WARNING,
                "nat.zones",
                f"Règle NAT « {rule.name} » : une règle NAT Check Point n'a pas de zone.",
                rule.id,
            )
        result["enabled"] = rule.enabled
        result["original-source"] = writer.single(rule.original_sources)
        result["original-destination"] = writer.single(rule.original_destinations)
        result["original-service"] = writer.single(rule.original_services)
        for key, target in (
            ("source", rule.translated_source_id),
            ("destination", rule.translated_destination_id),
            ("service", rule.translated_service_id),
        ):
            result[f"translated-{key}"] = writer.reference(target) if target else ORIGINAL
        return result


def _set_implicit_action(layer: LayerDraft, rulebase: Rulebase) -> None:
    """Action de fin de couche, réécrite seulement si elle diffère de l'attribut conservé."""
    raw = str(layer.meta.get("implicit-cleanup-action", "drop")).lower()
    allows = rulebase.implicit_action is Action.ALLOW
    if (raw == "accept") != allows:
        layer.meta["implicit-cleanup-action"] = "accept" if allows else "drop"


def _same_action(raw: object, rule: SecurityRule) -> bool:
    """Vrai si l'action d'origine, sans équivalent exact, correspond toujours à la règle."""
    if not isinstance(raw, str):
        return False
    return rule.action is (Action.ALLOW if raw in _CONDITIONAL else Action.DENY)


def _set_track(result: Json, rule: SecurityRule) -> None:
    """Colonne « Track », conservée telle quelle tant que la journalisation n'a pas changé."""
    track = result.get("track")
    kind = track.get("type") if isinstance(track, dict) else None
    logged = rule.log.at_start or rule.log.at_end
    if (kind not in (None, "", TRACK_NONE)) != logged:
        result["track"] = {"type": TRACK_LOG if logged else TRACK_NONE}
