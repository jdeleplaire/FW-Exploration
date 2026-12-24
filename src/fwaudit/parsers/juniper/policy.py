"""Politiques de sécurité Junos (ADR-0019).

L'équipement cherche d'abord dans les politiques de la paire de zones du flux, puis dans les
politiques globales, enfin applique ``default-policy``. Deux paires de zones ne concernent jamais
le même flux : une seule base ordonnée (paires, puis politiques globales) décrit donc exactement
cette évaluation.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import Application, RefList, SecurityProfileRef
from fwaudit.model.policy import (
    Action,
    AddressSpace,
    LogSetting,
    MatchScope,
    Rulebase,
    SecurityRule,
    UnparsedBlock,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.juniper.builder import ContextBuilder
from fwaudit.parsers.juniper.objects import ObjectReader
from fwaudit.parsers.juniper.tree import Node, own_statements, take
from fwaudit.vendors.juniper import (
    BLOCK_POLICY,
    EXT_APPROXIMATED,
    EXT_BLOCK,
    EXT_DEFAULT_ACTION,
    EXT_IMPLICIT,
    EXT_IMPLICIT_POLICY,
    EXT_OPTIONS,
    EXT_PREDEFINED,
    EXT_SCOPE,
    EXT_SOURCE,
    HOST_ZONE,
    SCOPE_GLOBAL,
    SCOPE_PAIR,
    source_lines,
)

ANY: Final = "any"
_ACTIONS: Final = {"permit": Action.ALLOW, "deny": Action.DENY, "reject": Action.REJECT}
_KNOWN_MATCH: Final = frozenset(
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
#: Sous-options de « permit » qui changent le traitement du flux ou l'ensemble des flux acceptés.
_PERMIT_NOTES: Final = {
    "tunnel": "envoi dans un tunnel VPN",
    "firewall-authentication": "authentification de l'utilisateur par le pare-feu",
    "destination-address": "condition sur la traduction de la destination",
}


class PolicyReader:
    """Lecture des politiques d'un contexte."""

    def __init__(self, ctx: ContextBuilder, objects: ObjectReader) -> None:
        """Prépare la lecture."""
        self.ctx = ctx
        self.objects = objects

    def read(self) -> None:
        """Lit les politiques de toutes les paires de zones, puis les politiques globales."""
        root = self.ctx.root.find("security", "policies")
        if root is None:
            self.ctx.extensions[EXT_IMPLICIT_POLICY] = True
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.absent",
                f"« {self.ctx.name} » : aucune politique de sécurité dans le fichier. Vérifier que "
                "l'export est complet et qu'il s'agit bien d'un pare-feu SRX.",
            )
            root = Node()
        rules: list[SecurityRule] = []
        for source in _children(root, "from-zone"):
            for target in _children(source, "to-zone"):
                off = root.inactive or source.inactive or target.inactive
                rules.extend(self._policies(target, (source.word, target.word), inactive=off))
        rules.sort(key=_first_rank)  # ordre du fichier, utile à la lecture du rapport
        shared = root.find("global")
        if shared is not None:
            rules.extend(self._policies(shared, None, inactive=root.inactive or shared.inactive))
        self._rulebase(root, rules)

    def _rulebase(self, root: Node, rules: list[SecurityRule]) -> None:
        """Base unique, terminée par l'action de ``default-policy`` (refus si elle est absente)."""
        default = root.get("default-policy")
        action = Action.ALLOW if default.has("permit-all") else Action.DENY
        extensions = take(own_statements([default])) if default.children else {}
        extensions[EXT_DEFAULT_ACTION] = action.value
        self.ctx.rulebases.append(
            Rulebase(
                id=self.ctx.make("rulebase", "security"),
                name="security policies",
                match_scope=MatchScope.GLOBAL,
                implicit_action=action,
                rules=tuple(rules),
                source_ref=self.ctx.state.source(own_statements([root])),
                vendor_extensions=extensions,
            )
        )

    def _policies(
        self, parent: Node, pair: tuple[str, str] | None, *, inactive: bool
    ) -> list[SecurityRule]:
        """Politiques d'une paire de zones, ou politiques globales (``pair`` absent)."""
        found: list[SecurityRule] = []
        for node in _children(parent, "policy"):
            if not any(s.verb == "set" for inner in node.walk() for s in inner.statements):
                continue  # seulement désactivée : aucune définition dans le fichier
            rule = self._rule(node, pair, enabled=not (inactive or node.inactive))
            if rule is not None:
                found.append(rule)
        inherited = [r.name for r in found if not r.vendor_extensions[EXT_SOURCE]]
        if inherited:
            self.ctx.state.issue(
                Severity.WARNING,
                "policy.inherited",
                f"{_where(pair)} : politique(s) héritée(s) d'un groupe, placée(s) en dernier "
                f"({', '.join(inherited)}). Vérifier leur place sur l'équipement.",
            )
        return found

    def _rule(
        self, node: Node, pair: tuple[str, str] | None, *, enabled: bool
    ) -> SecurityRule | None:
        match, then = node.get("match"), node.get("then")
        action = next((a.word for a in then.active() if a.word in _ACTIONS), None)
        sources, destinations = match.values("source-address"), match.values("destination-address")
        if action is None or not sources or not destinations:
            self._set_aside(node, pair, "action ou adresses absentes")
            return None
        notes = self._match_notes(match)
        from_zones, to_zones = self._zones(match, pair)
        services = self._services(match, notes)
        applications = [a for a in match.values("dynamic-application") if a not in {ANY, "none"}]
        users = [u for u in match.values("source-identity") if u != ANY]
        extensions = take(own_statements([node]))
        extensions[EXT_SCOPE] = SCOPE_PAIR if pair else SCOPE_GLOBAL
        options, profiles = self._treatment(then, action, notes)
        if notes:
            extensions[EXT_APPROXIMATED] = list(dict.fromkeys(notes))
        if options:
            extensions[EXT_OPTIONS] = list(options)
        log = then.values("log")
        side = pair or (None, None)
        return SecurityRule(
            id=self.ctx.make("rule", *(pair or (SCOPE_GLOBAL,)), node.word),
            name=node.word,
            enabled=enabled,
            action=_ACTIONS[action],
            source_zones=self._zone_refs(from_zones),
            destination_zones=self._zone_refs(to_zones),
            sources=self._addresses(sources, side[0]),
            destinations=self._addresses(destinations, side[1]),
            negate_source=match.has("source-address-excluded"),
            negate_destination=match.has("destination-address-excluded"),
            services=services,
            applications=tuple(map(self._dynamic_application, applications)) or ANY,
            users=tuple(map(self.ctx.user, users)) or ANY,
            schedule_id=self._schedule(node, notes, extensions),
            profile_ids=tuple(profiles),
            log=LogSetting(at_start="session-init" in log, at_end="session-close" in log),
            address_space=AddressSpace.POST_NAT,
            comment=node.value("description"),
            source_ref=self.ctx.state.source(own_statements([node])),
            vendor_extensions=extensions,
        )

    # --- Critères ------------------------------------------------------------------------------

    def _match_notes(self, match: Node) -> list[str]:
        return [f"critère {n.word}" for n in match.active() if n.word not in _KNOWN_MATCH]

    @staticmethod
    def _zones(match: Node, pair: tuple[str, str] | None) -> tuple[list[str], list[str]]:
        if pair is not None:
            return [pair[0]], [pair[1]]
        return match.values("from-zone"), match.values("to-zone")

    def _zone_refs(self, names: Sequence[str]) -> RefList:
        """Zones citées ; une politique globale sans zone les concerne toutes."""
        if not names or ANY in names:
            return ANY
        return tuple(
            self.ctx.zone(name, **{EXT_PREDEFINED: True})
            if name == HOST_ZONE
            else self.ctx.zone(name)
            for name in names
        )

    def _addresses(self, names: Sequence[str], zone: str | None) -> RefList:
        if ANY in names:
            return ANY
        zones = [zone] if zone else []
        return tuple(dict.fromkeys(self.objects.address(name, zones) for name in names))

    def _services(self, match: Node, notes: list[str]) -> RefList:
        """Applications (protocole et ports) de la politique."""
        names = match.values("application")
        if not names:
            notes.append("ports propres à l'application reconnue")
            return ANY
        if ANY in names:
            return ANY
        found = tuple(dict.fromkeys(self.objects.application(name) for name in names))
        notes.extend(self.objects.notes[ref] for ref in found if ref in self.objects.notes)
        return found

    def _dynamic_application(self, name: str) -> str:
        """Application reconnue par AppID, avec le nom que lui donne Junos."""
        element_id = self.ctx.make("application", name)
        self.ctx.applications.setdefault(
            element_id,
            Application(
                id=element_id,
                name=name,
                vendor_app_id=name,
                vendor_extensions={EXT_PREDEFINED: True},
            ),
        )
        return element_id

    def _schedule(
        self, node: Node, notes: list[str], extensions: dict[str, JsonValue]
    ) -> str | None:
        name = node.value("scheduler-name")
        if name is None:
            return None
        found = self.ctx.schedules.get(name)
        if found is None:
            notes.append(f"plage horaire « {name} » non définie")
            extensions[EXT_APPROXIMATED] = list(dict.fromkeys(notes))
            return None
        return found.id

    # --- Traitement ----------------------------------------------------------------------------

    def _treatment(self, then: Node, action: str, notes: list[str]) -> tuple[list[str], list[str]]:
        """Options non modélisées et profils de sécurité."""
        options = [n.word for n in then.active() if n.word not in {*_ACTIONS, "log"}]
        profiles: list[str] = []
        for node in then.get(action).active():
            if node.word == "application-services":
                profiles = [
                    self._profile(service, words)
                    for service in node.active()
                    for words in service.paths()
                ]
            elif node.word in _PERMIT_NOTES:
                notes.append(_PERMIT_NOTES[node.word])
            else:
                options.append(f"{action} {node.word}")
        return options, list(dict.fromkeys(profiles))

    def _profile(self, service: Node, words: list[str]) -> str:
        """Profil de sécurité : service applicatif et nom du profil."""
        name = words[-1] if words else service.word
        element_id = self.ctx.make("profile", service.word, name)
        self.ctx.profiles.setdefault(
            element_id,
            SecurityProfileRef(
                id=element_id,
                name=name,
                profile_type=service.word,
                vendor_extensions={EXT_IMPLICIT: True},
            ),
        )
        return element_id

    def _set_aside(self, node: Node, pair: tuple[str, str] | None, reason: str) -> None:
        """Politique illisible : conservée telle quelle, jamais interprétée."""
        statements = own_statements([node])
        extensions = take(statements)
        element_id = self.ctx.make("unparsed", "policy", *(pair or (SCOPE_GLOBAL,)), node.word)
        self.ctx.unparsed.append(
            UnparsedBlock(
                id=element_id,
                name=f"politique {node.word}",
                text="\n".join(s.text for s in statements if s.group is None) or node.word,
                reason=f"politique incomplète ({reason})",
                source_ref=self.ctx.state.source(statements),
                vendor_extensions={**extensions, EXT_BLOCK: BLOCK_POLICY},
            )
        )
        self.ctx.state.issue(
            Severity.BLOCKING,
            "policy.unreadable",
            f"{_where(pair)}, politique « {node.word} » : {reason}. Elle n'est pas analysée ; "
            "elle est conservée telle quelle.",
            element_id,
        )


def _children(node: Node, word: str) -> Iterable[Node]:
    """Enfants de ``word``, désactivés compris."""
    found = node.find(word)
    return list(found.children.values()) if found is not None else []


def _first_rank(rule: SecurityRule) -> tuple[bool, int]:
    """Place de la première instruction d'une politique ; les politiques héritées sont après."""
    source = source_lines(rule)
    return not source, source[0][0] if source else 0


def _where(pair: tuple[str, str] | None) -> str:
    return f"De « {pair[0]} » vers « {pair[1]} »" if pair else "Politiques globales"
