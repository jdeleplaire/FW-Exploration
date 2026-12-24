"""Rendu Junos de la politique de sécurité (ADR-0019).

Junos évalue les politiques d'une paire de zones avant les politiques globales. Une base lue dans
un Junos garde cette disposition ; celle d'un autre constructeur est écrite tout entière en
politiques globales, qui acceptent plusieurs zones et respectent l'ordre d'origine. Une
autorisation dont un critère se perdrait est écrite désactivée et signalée comme point bloquant.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from fwaudit.model.base import Vendor
from fwaudit.model.objects import RefList, SecurityProfileRef
from fwaudit.model.policy import (
    Action,
    AddressSpace,
    MatchScope,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.report import Severity
from fwaudit.renderers.base import foreign_policy_issues, layered_policy_issues
from fwaudit.renderers.juniper.objects import ObjectWriter
from fwaudit.renderers.juniper.state import (
    ANY,
    Output,
    Section,
    Spot,
    Words,
    clean_name,
    distinct,
    places,
    text_words,
)
from fwaudit.vendors.juniper import EXT_DEFAULT_ACTION, EXT_SCOPE, SCOPE_GLOBAL, source_lines

_POLICIES: Final = ("security", "policies")
_STAGES: Final = {"pre": 0, "main": 1, "post": 2, "default": 3}
_ACTIONS: Final = {Action.ALLOW: "permit", Action.DENY: "deny", Action.REJECT: "reject"}
_MATCH: Final = frozenset(
    {
        "source-address",
        "destination-address",
        "source-address-excluded",
        "destination-address-excluded",
        "application",
        "source-identity",
        "dynamic-application",
        "from-zone",
        "to-zone",
    }
)
_PAIR_DEPTH: Final = 8  # security policies from-zone A to-zone B policy N
_GLOBAL_DEPTH: Final = 5  # security policies global policy N
_SERVICE_WORDS: Final = 3  # then permit application-services


@dataclass
class _Zoned:
    """Règle et zones que sa base impose (access-list d'interface).

    Attributes:
        rule: règle.
        zone: zone source imposée par la base.
        lost: critères que la base d'origine portait et qui se perdent.
    """

    rule: SecurityRule
    zone: str | None = None
    lost: tuple[str, ...] = ()


class PolicyWriter:
    """Écriture de la politique d'un contexte."""

    def __init__(self, output: Output, objects: ObjectWriter) -> None:
        """Prépare l'écriture."""
        self.output = output
        self.objects = objects
        self._names: dict[Words, set[str]] = {}
        self._global = False  # une politique globale a été écrite : les suivantes le seront aussi

    def write(self) -> None:
        """Écrit toutes les bases de règles."""
        context = self.output.context
        rulebases = sorted(context.rulebases, key=lambda rb: (_STAGES[rb.stage.value], rb.order))
        if not self.output.native:
            issues = self.output.state.issues
            issues.extend(layered_policy_issues(context))
            issues.extend(foreign_policy_issues(context, AddressSpace.POST_NAT, Vendor.JUNIPER))
        rules = [zoned for rulebase in rulebases for zoned in self._zoned(rulebase)]
        scoped = [(zoned, self._scope(zoned.rule)) for zoned in rules]
        # Paires de zones et politiques globales sont deux listes : chacune a son propre ordre.
        self._write_list([(zoned, scope) for zoned, scope in scoped if scope])
        self._write_list([(zoned, scope) for zoned, scope in scoped if not scope])
        self._default_policy(rulebases)

    def _write_list(self, scoped: list[tuple[_Zoned, Words]]) -> None:
        """Écrit une suite ordonnée de politiques, à leur place d'origine si l'ordre a tenu."""
        rules = [zoned.rule for zoned, _ in scoped]
        order = places(rules)
        moved = order is None
        if order is None:
            self.output.state.issue(
                Severity.WARNING,
                "policy.reordered",
                f"« {self.output.context.name} » : ordre des règles modifié, politique réécrite à "
                "la suite.",
            )
            order = [min(rank for rule in rules for rank, _ in source_lines(rule))] * len(rules)
        for (zoned, scope), place in zip(scoped, order, strict=True):
            self._write(zoned, scope, place, moved=moved)

    def _zoned(self, rulebase: Rulebase) -> list[_Zoned]:
        """Règles d'une base, avec la zone de son interface s'il s'agit d'une access-list."""
        if rulebase.match_scope is MatchScope.INTERFACE_OUT:
            lost = ("filtrage en sortie d'interface",)
            return [_Zoned(rule, None, lost) for rule in rulebase.rules]
        if rulebase.match_scope is not MatchScope.INTERFACE_IN:
            return [_Zoned(rule) for rule in rulebase.rules]
        zone = self._zone_of(rulebase.interface_id)
        missing: tuple[str, ...] = () if zone else ("interface d'entrée sans zone",)
        return [_Zoned(rule, zone, missing) for rule in rulebase.rules]

    def _zone_of(self, interface_id: str | None) -> str | None:
        """Zone d'une interface, que le lien soit porté par l'interface ou par la zone."""
        context = self.output.context
        for interface in context.interfaces:
            if interface.id == interface_id and interface.zone_id:
                return interface.zone_id
        return next((z.id for z in context.zones if interface_id in z.interface_ids), None)

    def _default_policy(self, rulebases: list[Rulebase]) -> None:
        """Action par défaut : refus, sauf si la dernière base accepte tout."""
        if not rulebases:
            return
        last = rulebases[-1]
        word = "permit-all" if last.implicit_action is Action.ALLOW else "deny-all"
        source = source_lines(last)
        read = last.vendor_extensions.get(EXT_DEFAULT_ACTION, Action.DENY.value)
        if last.implicit_action.value == read:
            self.output.original(last, Section.POLICY)
            return
        place = source[0][0] if source else None
        self.output.line((*_POLICIES, "default-policy", word), Section.POLICY, place)
        if word == "permit-all":
            self.output.state.issue(
                Severity.WARNING,
                "policy.implicit_allow",
                f"« {last.name} » : l'acceptation implicite d'origine devient « default-policy "
                "permit-all », qui vaut pour toutes les zones.",
                last.id,
            )

    # --- Une règle -----------------------------------------------------------------------------

    def _write(self, zoned: _Zoned, scope: Words, place: float | None, *, moved: bool) -> None:
        rule = zoned.rule
        kept_scope = (rule.vendor_extensions.get(EXT_SCOPE) == SCOPE_GLOBAL) == (not scope)
        if self.output.unchanged(rule) and kept_scope and not moved:
            self.output.original(rule, Section.POLICY)
            return
        lost = [*zoned.lost]
        facts = self._facts(rule, zoned.zone, scope, lost)
        head = (*_POLICIES, *scope) if scope else (*_POLICIES, "global")
        path = (*head, "policy", self._name(rule, head))
        origin = self.output.path_of(rule)
        depth = _GLOBAL_DEPTH if origin[2:3] == ("global",) else _PAIR_DEPTH
        self.output.merge(rule, Spot(path, Section.POLICY, depth, place), facts, _fact)
        inactive = not rule.enabled
        if lost:
            self._report(rule, lost)
            inactive = inactive or rule.action is Action.ALLOW
        written = any(text.startswith("deactivate ") for _, text in source_lines(rule))
        if inactive and not (written and not rule.enabled):
            self.output.deactivate(path, Section.POLICY)

    def _name(self, rule: SecurityRule, head: Words) -> str:
        """Nom unique parmi les politiques du même niveau."""
        used = self._names.setdefault(head, set())
        name = (
            rule.name if EXT_SCOPE in rule.vendor_extensions else clean_name(rule.name, strict=True)
        )
        found = distinct(name, used)
        used.add(found)
        return found

    def _scope(self, rule: SecurityRule) -> Words:
        """``from-zone A to-zone B``, ou rien pour une politique globale.

        Une règle qui suit une politique globale doit l'être aussi, sans quoi elle passerait
        avant.
        """
        single = all(
            zones != ANY and len(zones) == 1
            for zones in (rule.source_zones, rule.destination_zones)
        )
        wanted = rule.vendor_extensions.get(EXT_SCOPE) != SCOPE_GLOBAL and self.output.native
        if self._global or not single or not wanted:
            self._global = True
            return ()
        names = [self.output.name(z[0]) for z in (rule.source_zones, rule.destination_zones)]
        return ("from-zone", names[0], "to-zone", names[1])

    def _facts(
        self, rule: SecurityRule, zone: str | None, scope: Words, lost: list[str]
    ) -> dict[Words, Words]:
        """Tout ce que le NIR dit d'une règle, en fins de commande."""
        tails: list[Words] = []
        if rule.comment:
            tails.append(("description", text_words(rule.comment)))
        tails.extend(self._addresses(rule, scope, lost))
        if not scope:
            tails.extend(self._zones(rule, zone))
        tails.extend(self._identities(rule, lost))
        tails.append(("then", _ACTIONS[rule.action]))
        for flag, word in ((rule.log.at_start, "session-init"), (rule.log.at_end, "session-close")):
            if flag:
                tails.append(("then", "log", word))
        if rule.schedule_id is not None:
            if self.objects.schedulable(rule.schedule_id):
                tails.append(("scheduler-name", self.output.name(rule.schedule_id)))
            else:
                lost.append("plage horaire")
        facts = {_fact(tail) or tail: tail for tail in tails}
        facts.update(self._profiles(rule))
        return facts

    def _addresses(self, rule: SecurityRule, scope: Words, lost: list[str]) -> list[Words]:
        """Adresses et services ; un critère impossible à écrire vaut « any » et est signalé."""
        tails: list[Words] = []
        sides = (
            ("source", rule.sources, rule.negate_source, scope[1:2]),
            ("destination", rule.destinations, rule.negate_destination, scope[3:4]),
        )
        for side, refs, negated, zones in sides:
            names = self.objects.address_names(refs, zones[0] if zones else None)
            if names is None:
                lost.append(f"adresses {side}")
            # Une adresse impossible à écrire donne « any » : la règle est alors désactivée.
            tails.extend(("match", f"{side}-address", name) for name in names or [ANY])
            if negated and names is not None:
                tails.append(("match", f"{side}-address-excluded"))
        applications = self.objects.application_names(rule.services)
        if applications is None:
            lost.append("services")
        tails.extend(("match", "application", name) for name in applications or [ANY])
        return tails

    def _zones(self, rule: SecurityRule, imposed: str | None) -> list[Words]:
        """Zones d'une politique globale."""
        sources: RefList = rule.source_zones
        if imposed is not None and sources == ANY:
            sources = (imposed,)
        return [
            ("match", word, self.output.name(zone))
            for word, zones in (("from-zone", sources), ("to-zone", rule.destination_zones))
            if zones != ANY
            for zone in zones
        ]

    def _identities(self, rule: SecurityRule, lost: list[str]) -> list[Words]:
        """Applications reconnues et utilisateurs : propres à chaque constructeur."""
        found: list[Words] = []
        for word, refs, label in (
            ("dynamic-application", rule.applications, "applications reconnues"),
            ("source-identity", rule.users, "utilisateurs"),
        ):
            if refs == ANY:
                continue
            if self.output.native:
                found.extend(("match", word, self.output.elements[ref].name) for ref in refs)
            else:
                lost.append(label)
        return found

    def _profiles(self, rule: SecurityRule) -> dict[Words, Words]:
        """Profils de sécurité, écrits seulement s'ils viennent d'un Junos."""
        if not rule.profile_ids:
            return {}
        if not self.output.native or rule.action is not Action.ALLOW:
            self.output.state.issue(
                Severity.LOSS,
                "policy.profiles",
                f"Règle « {rule.name} » : profils de sécurité (IPS, antivirus…) à recréer sur le "
                "SRX, non écrits ; le trafic accepté n'est plus inspecté.",
                rule.id,
            )
            return {}
        found: dict[Words, Words] = {}
        for ref in rule.profile_ids:
            profile = self.output.elements[ref]
            if isinstance(profile, SecurityProfileRef):
                kind, name = profile.profile_type, profile.name
                words = (kind, "profile-name", name) if kind == "ssl-proxy" else (kind, name)
                tail = ("then", "permit", "application-services", *words)
                found["profile", kind, name] = tail if kind != name else tail[:-1]
        return found

    def _report(self, rule: SecurityRule, lost: list[str]) -> None:
        outcome = (
            "écrite désactivée pour ne rien autoriser de plus"
            if rule.action is Action.ALLOW
            else "le refus écrit est plus large que l'original"
        )
        self.output.state.issue(
            Severity.BLOCKING,
            "policy.widened",
            f"Règle « {rule.name} » : critères sans équivalent Junos "
            f"({', '.join(dict.fromkeys(lost))}) ; {outcome}. À reprendre à la main.",
            rule.id,
        )


def _fact(tail: Words) -> Words | None:
    """Fait énoncé par la fin d'une ligne de politique, ``None`` si le NIR ne le porte pas."""
    match tail:
        case ["then", "permit", "application-services", kind, *rest]:
            return ("profile", kind, rest[-1] if rest else kind)
        case ["then", "permit" | "deny" | "reject" as action, *_]:
            return ("then", action)
        case ["then", "log", "session-init" | "session-close"]:
            return tail
        case ["match", word, *_] if word in _MATCH:
            return tail
        case ["scheduler-name" | "description", *_]:
            return tail
    return None


__all__ = ["PolicyWriter"]
