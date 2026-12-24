"""Rendu ASA de la politique : access-lists, ``access-group`` et NAT (ADR-0018).

Une access-list ASA filtre **à l'entrée d'une interface** : la zone source choisit l'access-list,
la zone destination n'est pas exprimable. Une autorisation dont un critère se perdrait est écrite
``inactive`` et signalée comme point bloquant : une conversion n'élargit jamais une règle.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Final

from fwaudit.model.base import Vendor
from fwaudit.model.objects import AddressGroup, AddressObject, RefList, ServiceObject
from fwaudit.model.policy import (
    Action,
    AddressSpace,
    MatchScope,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
    UnparsedBlock,
)
from fwaudit.model.report import Severity
from fwaudit.renderers.base import foreign_policy_issues, layered_policy_issues
from fwaudit.renderers.cisco.objects import ObjectWriter
from fwaudit.renderers.cisco.state import MAX_NAME, Output, Section, clean_name
from fwaudit.vendors.cisco import (
    BLOCK_ACE,
    EXT_ACL,
    EXT_APPROXIMATED,
    EXT_BLOCK,
    EXT_GLOBAL_LOG,
    EXT_IMPLICIT,
    EXT_NAT_MAPPED,
    EXT_NAT_OBJECT,
    EXT_OPTIONS,
    EXT_RULE_ID,
    source_lines,
)
from fwaudit.vendors.provenance import as_strings

ANY: Final = "any"
MAX_REMARK: Final = 99
_STAGES: Final = {"pre": 0, "main": 1, "post": 2, "default": 3}
_INTERFACE_SCOPES: Final = {MatchScope.INTERFACE_IN: "in", MatchScope.INTERFACE_OUT: "out"}


@dataclass
class AclPlan:
    """Access-list à écrire.

    Attributes:
        name: nom ASA.
        rules: règles, dans l'ordre.
        bindings: fins de commande ``access-group``.
        zone: zone source couverte par le choix de l'interface.
        permits_rest: la base d'origine accepte ce qu'aucune règle ne retient.
        kept: lignes conservées à replacer entre les règles.
        anchor: élément qui donne la place d'origine.
    """

    name: str
    rules: Sequence[SecurityRule]
    bindings: list[str] = field(default_factory=list)
    zone: str | None = None
    scope: MatchScope = MatchScope.GLOBAL
    permits_rest: bool = False
    kept: list[UnparsedBlock] = field(default_factory=list)
    anchor: SecurityRule | None = None


class PolicyWriter:
    """Écriture de la politique d'un contexte."""

    def __init__(self, output: Output, objects: ObjectWriter) -> None:
        """Prépare l'écriture."""
        self.output = output
        self.objects = objects

    def write(self) -> None:
        """Écrit toutes les bases de règles."""
        context = self.output.context
        self.output.state.issues.extend(layered_policy_issues(context))
        self.output.state.issues.extend(
            foreign_policy_issues(context, AddressSpace.POST_NAT, Vendor.CISCO)
        )
        native = [rb for rb in context.rulebases if EXT_ACL in rb.vendor_extensions]
        foreign = [rb for rb in context.rulebases if EXT_ACL not in rb.vendor_extensions]
        for name in dict.fromkeys(str(rb.vendor_extensions[EXT_ACL]) for rb in native):
            self._native(name, [rb for rb in native if rb.vendor_extensions[EXT_ACL] == name])
        for rulebase in foreign:
            if rulebase.match_scope in _INTERFACE_SCOPES:
                self._interface_rulebase(rulebase)
        rest = [rb for rb in foreign if rb.match_scope not in _INTERFACE_SCOPES]
        if not self.output.native:
            # Même niveau de sécurité partout : la commande est requise pour que les interfaces
            # communiquent, et chaque interface reçoit alors une access-list, même vide de règle.
            command = "same-security-traffic permit inter-interface"
            self.output.new(Section.INTERFACE, command)
        if not self.output.native and not context.rulebases:
            self._write_acl(AclPlan("global_access", (), ["global"]))
        elif rest:
            self._zoned(sorted(rest, key=lambda rb: (_STAGES[rb.stage.value], rb.order)))

    # --- Access-lists lues dans un ASA ---------------------------------------------------------

    def _native(self, name: str, rulebases: list[Rulebase]) -> None:
        """Access-list d'origine : intacte, ou régénérée si une règle a changé.

        Une access-list partagée entre interfaces n'est modifiée que pour celles dont la copie a
        changé : elles reçoivent une access-list à leur nom.
        """
        changed = [rb for rb in rulebases if not self.output.unchanged(rb)]
        kept = [
            block
            for block in self.output.context.unparsed
            if block.vendor_extensions.get(EXT_BLOCK) == BLOCK_ACE
            and block.vendor_extensions.get(EXT_ACL) == name
        ]
        for rulebase in rulebases:
            if rulebase in changed:
                continue
            self.output.original(rulebase, Section.BINDING)
            for rule in rulebase.rules:
                self.output.original(rule, Section.ACL)
        intact = len(changed) < len(rulebases)
        for position, rulebase in enumerate(changed):
            alone = not intact and position == 0
            own = name if alone else clean_name(f"{name}_{rulebase.id[-6:]}", MAX_NAME)
            anchor = next((r for r in rulebase.rules if source_lines(r)), None)
            plan = AclPlan(
                own,
                rulebase.rules,
                scope=rulebase.match_scope,
                zone=self._zone_of(rulebase),
                permits_rest=rulebase.implicit_action is Action.ALLOW,
                kept=kept if alone else [],
                anchor=anchor if alone else None,
            )
            self._write_acl(plan)
            text = f"access-group {own} {self._binding(rulebase)}"
            self.output.replace(rulebase, Section.BINDING, text)

    def _binding(self, rulebase: Rulebase) -> str:
        direction = _INTERFACE_SCOPES.get(rulebase.match_scope)
        if direction is None or rulebase.interface_id is None:
            return "global"
        nameif = self.output.nameifs.get(rulebase.interface_id, rulebase.interface_id)
        return f"{direction} interface {nameif}"

    def _zone_of(self, rulebase: Rulebase) -> str | None:
        interface = self.output.elements.get(rulebase.interface_id or "")
        return getattr(interface, "zone_id", None)

    # --- Politiques d'autres constructeurs -----------------------------------------------------

    def _interface_rulebase(self, rulebase: Rulebase) -> None:
        plan = AclPlan(
            clean_name(rulebase.name, MAX_NAME),
            rulebase.rules,
            [self._binding(rulebase)],
            zone=self._zone_of(rulebase),
            scope=rulebase.match_scope,
            permits_rest=rulebase.implicit_action is Action.ALLOW,
        )
        self._write_acl(plan)

    def _zoned(self, rulebases: list[Rulebase]) -> None:
        """Politique par zones : une access-list par zone source, ou une seule, globale."""
        rules = [rule for rulebase in rulebases for rule in rulebase.rules]
        permits = rulebases[-1].implicit_action is Action.ALLOW
        if all(rule.source_zones == ANY for rule in rules) or not self.output.zone_nameifs:
            self._write_acl(AclPlan("global_access", rules, ["global"], permits_rest=permits))
            return
        for zone in self.output.context.zones:
            nameifs = self.output.zone_nameifs.get(zone.id, [])
            selected = [r for r in rules if r.source_zones == ANY or zone.id in r.source_zones]
            if not nameifs:
                if any(r.source_zones != ANY for r in selected):
                    self.output.state.issue(
                        Severity.BLOCKING,
                        "policy.zone",
                        f"Zone « {zone.name} » sans interface : ses règles ne peuvent être "
                        "rattachées à aucune access-list, elles ne sont pas écrites.",
                        zone.id,
                    )
                continue
            plan = AclPlan(
                clean_name(f"{zone.name}_access_in", MAX_NAME),
                selected,
                [f"in interface {nameif}" for nameif in nameifs],
                zone=zone.id,
                scope=MatchScope.INTERFACE_IN,
                permits_rest=permits,
            )
            self._write_acl(plan)

    # --- Écriture d'une access-list ------------------------------------------------------------

    def _write_acl(self, plan: AclPlan) -> None:
        lines: list[str] = []
        kept = sorted(plan.kept, key=lambda block: source_lines(block)[0][0])
        for rule in plan.rules:
            source = source_lines(rule)
            while kept and source and source_lines(kept[0])[0][0] < source[0][0]:
                lines.append(self._claim(kept.pop(0)))
            lines.extend(self._rule_lines(rule, plan, source))
        lines.extend(self._claim(block) for block in kept)
        if plan.permits_rest:
            lines.append(f"access-list {plan.name} extended permit ip any any")
            self.output.state.issue(
                Severity.WARNING,
                "policy.implicit_allow",
                f"Access-list « {plan.name} » : l'acceptation implicite d'origine devient une "
                "règle finale explicite « permit ip any any ».",
            )
        if not lines and plan.bindings:  # aucune règle : le refus implicite devient explicite
            lines.append(f"access-list {plan.name} extended deny ip any any")
        if lines:
            text = "\n".join(lines)
            if plan.anchor is not None:
                self.output.replace(plan.anchor, Section.ACL, text)
            else:
                self.output.new(Section.ACL, text)
        for binding in plan.bindings:
            self.output.new(Section.BINDING, f"access-group {plan.name} {binding}")

    def _claim(self, block: UnparsedBlock) -> str:
        self.output.claimed.add(block.id)
        return block.text

    def _rule_lines(
        self, rule: SecurityRule, plan: AclPlan, source: list[tuple[int, str]]
    ) -> list[str]:
        """Lignes d'une règle : d'origine si elle n'a pas changé, régénérées sinon."""
        if self.output.unchanged(rule):
            head = f"access-list {rule_acl(source)} "
            return [t.replace(head, f"access-list {plan.name} ", 1) for _, t in source]
        lost: list[str] = []
        protocol, source_port, destination_port = self._services(rule, lost)
        # Négation non exprimable : « any » la contient, l'adresse niée seule la fausserait.
        sources = ANY if rule.negate_source else rule.sources
        destinations = ANY if rule.negate_destination else rule.destinations
        words = [
            "advanced" if self.output.ftd else "extended",
            "permit" if rule.action is Action.ALLOW else "deny",
            protocol,
            *self._side(rule.source_zones, sources, lost, "source"),
            source_port,
            *self._side(rule.destination_zones, destinations, lost, "destination"),
            destination_port,
            *self._options(rule, lost),
        ]
        lost.extend(self._zone_losses(rule, plan))
        lost.extend(_unsupported(rule))
        if lost:
            self._report(rule, lost)
        if not rule.enabled or (lost and rule.action is Action.ALLOW):
            words.append("inactive")
        self._report_degraded(rule)
        remarks = [] if source else [rule.name]
        remarks.extend((rule.comment or "").splitlines())
        return [
            *(f"access-list {plan.name} remark {text[:MAX_REMARK]}" for text in remarks if text),
            f"access-list {plan.name} {' '.join(word for word in words if word)}",
        ]

    def _report_degraded(self, rule: SecurityRule) -> None:
        """Pertes qui ne changent pas le trafic visé par la règle."""
        if rule.action is Action.REJECT:
            self.output.state.issue(
                Severity.LOSS,
                "policy.reject",
                f"Règle « {rule.name} » : le rejet actif devient un refus silencieux (deny).",
                rule.id,
            )
        if rule.profile_ids:
            self.output.state.issue(
                Severity.LOSS,
                "policy.profiles",
                f"Règle « {rule.name} » : profils de sécurité (IPS, antivirus…) sans équivalent "
                "dans une access-list, non écrits ; le trafic accepté n'est plus inspecté.",
                rule.id,
            )

    def _services(self, rule: SecurityRule, lost: list[str]) -> tuple[str, str, str]:
        found = self.objects.service_words(rule.services)
        if found is None:
            lost.append("services")
            return "ip", "", ""
        return found

    def _side(self, zones: RefList, refs: RefList, lost: list[str], label: str) -> list[str]:
        """Interface (FTD) et adresses d'un côté de la règle."""
        words: list[str] = []
        if self.output.ftd and zones != ANY:
            names = [self.output.name(zone) for zone in zones]
            words.extend(["ifc", names[0]])
            if len(names) > 1:
                lost.append(f"zones {label} multiples")
        address = self.objects.address_words(refs)
        if address is None:
            lost.append(f"adresses {label}")
        return [*words, address or ANY]

    def _options(self, rule: SecurityRule, lost: list[str]) -> list[str]:
        """Journalisation, plage horaire et identifiant de règle."""
        words: list[str] = []
        if rule.schedule_id is not None:
            if self.objects.schedulable(rule.schedule_id):
                words.append(f"time-range {self.output.name(rule.schedule_id)}")
            else:
                lost.append("plage horaire")
        if self.output.ftd:
            rule_id = rule.vendor_extensions.get(EXT_RULE_ID)
            words.extend(["rule-id", str(rule_id)] if rule_id else [])
            kind = {(True, True): "both", (True, False): "flow-start", (False, True): "flow-end"}
            event = kind.get((rule.log.at_start, rule.log.at_end))
            return [*words, *(["event-log", event] if event else [])]
        original = next(
            (o for o in as_strings(rule.vendor_extensions.get(EXT_OPTIONS)) if o[:3] == "log"), ""
        )
        implied = rule.vendor_extensions.get(EXT_GLOBAL_LOG) and not rule.log.at_start
        if (rule.log.at_start or rule.log.at_end) and not implied:
            return [original if original.startswith("log ") else "log", *words]
        return ["log disable", *words] if original == "log disable" else words

    def _zone_losses(self, rule: SecurityRule, plan: AclPlan) -> list[str]:
        """Zones que le choix de l'interface ne couvre pas."""
        if self.output.ftd:
            return []
        lost = []
        outbound = plan.scope is MatchScope.INTERFACE_OUT
        for label, zones, covered in (
            ("source", rule.source_zones, None if outbound else plan.zone),
            ("destination", rule.destination_zones, plan.zone if outbound else None),
        ):
            if zones != ANY and (covered is None or covered not in zones):
                lost.append(f"zone {label}")
        return lost

    def _report(self, rule: SecurityRule, lost: list[str]) -> None:
        outcome = (
            "écrite inactive pour ne rien autoriser de plus"
            if rule.action is Action.ALLOW
            else "le refus écrit est plus large que l'original"
        )
        self.output.state.issue(
            Severity.BLOCKING,
            "policy.widened",
            f"Règle « {rule.name} » : critères sans équivalent ASA "
            f"({', '.join(dict.fromkeys(lost))}) ; {outcome}. À reprendre à la main.",
            rule.id,
        )


def rule_acl(source: list[tuple[int, str]]) -> str:
    """Nom de l'access-list dans les lignes d'origine d'une règle."""
    return source[0][1].split()[1]


def _unsupported(rule: SecurityRule) -> Iterable[str]:
    """Critères d'une règle qu'une access-list ne sait pas porter."""
    if rule.negate_source or rule.negate_destination:
        yield "négation"
    if rule.applications != ANY:
        yield "applications"
    if rule.users != ANY:
        yield "utilisateurs"
    yield from as_strings(rule.vendor_extensions.get(EXT_APPROXIMATED))


# --- NAT --------------------------------------------------------------------------------------


class NatWriter:
    """Écriture des règles NAT."""

    def __init__(self, output: Output, objects: ObjectWriter) -> None:
        """Prépare l'écriture."""
        self.output = output
        self.objects = objects

    def write(self) -> None:
        """Écrit les bases NAT dans l'ordre d'évaluation."""
        for rulebase in sorted(self.output.context.nat_rulebases, key=lambda rb: rb.order):
            for rule in self._in_order(rulebase):
                if self.output.unchanged(rule):
                    self.output.original(rule, Section.NAT)
                    continue
                text = self._text(rule, after=rulebase.name.endswith("after-auto"))
                if text is None:
                    self.output.state.issue(
                        Severity.LOSS,
                        "nat.unconverted",
                        f"Règle NAT « {rule.name} » sans équivalent ASA direct : non écrite.",
                        rule.id,
                    )
                else:
                    self.output.replace(rule, Section.NAT, text)

    def _in_order(self, rulebase: NatRulebase) -> list[NatRule]:
        """Règles, en oubliant les places d'origine si l'ordre a été modifié."""
        ranks = [source_lines(r)[0][0] for r in rulebase.rules if source_lines(r)]
        is_object = any(EXT_NAT_OBJECT in r.vendor_extensions for r in rulebase.rules)
        if is_object or ranks == sorted(ranks):
            return list(rulebase.rules)
        self.output.state.issue(
            Severity.WARNING,
            "nat.reordered",
            f"« {rulebase.name} » : ordre modifié, règles réécrites à la suite.",
            rulebase.id,
        )
        return [_unplaced(rule) for rule in rulebase.rules]

    def _text(self, rule: NatRule, *, after: bool) -> str | None:
        zones = self._zones(rule)
        source = self._source(rule)
        if zones is None or source is None:
            return None
        ext = rule.vendor_extensions
        options = as_strings(ext.get(EXT_OPTIONS))
        name = ext.get(EXT_NAT_OBJECT)
        if isinstance(name, str):
            return self._object_text(rule, name, zones, source, options)
        destination = self._destination(rule)
        service = self._service(rule)
        if destination is None or service is None:
            return None
        if rule.nat_type is NatType.STATIC and "unidirectional" not in options:
            options.append("unidirectional")
        parts = [
            f"nat {zones}".strip(),
            "after-auto" if after else "",
            f"source {source}",
            destination,
            service,
            *options,
            "" if rule.enabled else "inactive",
            f"description {' '.join(rule.comment.split())[:200]}" if rule.comment else "",
        ]
        return " ".join(part for part in parts if part)

    def _object_text(
        self, rule: NatRule, name: str, zones: str, source: str, options: list[str]
    ) -> str | None:
        """NAT d'objet : ``source`` vaut ``static|dynamic RÉEL TRADUIT``."""
        mode, _real, mapped = source.split(" ", 2)
        words = ["nat", zones, mode, mapped]
        if rule.original_services != ANY:
            real = self.output.elements[rule.original_services[0]]
            target = self.output.elements.get(rule.translated_service_id or "")
            if not isinstance(real, ServiceObject) or not isinstance(target, ServiceObject):
                return None
            if not real.source_ports or not target.source_ports:
                return None
            protocol = {6: "tcp", 17: "udp"}.get(real.protocol, str(real.protocol))
            ports = f"{real.source_ports[0].start} {target.source_ports[0].start}"
            words.extend(["service", protocol, ports])
        return f"object network {name}\n " + " ".join(w for w in [*words, *options] if w)

    def _zones(self, rule: NatRule) -> str | None:
        """``(réelle,traduite)`` ; ``None`` si une zone ne se réduit pas à une interface."""
        names = []
        for zones in (rule.source_zones, rule.destination_zones):
            if zones == ANY:
                names.append(ANY)
                continue
            nameifs = [n for zone in zones for n in self.output.zone_nameifs.get(zone, [])]
            if len(nameifs) != 1:
                return None
            names.append(nameifs[0])
        return "" if names == [ANY, ANY] else f"({names[0]},{names[1]})"

    def _operand(self, refs: RefList) -> str | None:
        """Objet ou groupe désignant ``refs`` (une règle NAT ne cite jamais une valeur en clair)."""
        if refs == ANY:
            return ANY
        words = self.objects.address_words(refs)
        if words is None or words == ANY:
            return words
        if words.startswith("object"):
            return words.split()[1]
        element = self.output.elements[refs[0]]
        if isinstance(element, AddressObject) and element.vendor_extensions.get(EXT_IMPLICIT):
            return self.objects.auxiliary("network", [f"network-object {words}"])
        return None

    def _source(self, rule: NatRule) -> str | None:
        """``static|dynamic RÉEL TRADUIT``."""
        real = self._operand(rule.original_sources)
        target = rule.translated_source_id
        mapped = self._operand((target,)) if target is not None else None
        if real is None or (target is not None and mapped is None):
            return None
        words = as_strings(rule.vendor_extensions.get(EXT_NAT_MAPPED))
        if words:
            head = [mapped] if mapped is not None and words[0] == "interface" else []
            if words[0] == "pat-pool" and mapped is not None:
                words = ["pat-pool", mapped, *words[1:]]
            mode = "dynamic" if rule.nat_type is NatType.DYNAMIC else "static"
            return " ".join([mode, real, *head, *words])
        if rule.nat_type in {NatType.DYNAMIC, NatType.SOURCE}:
            element = self.output.elements.get(target or "")
            if isinstance(element, AddressGroup):
                mapped = f"pat-pool {mapped}"
            return f"dynamic {real} {mapped or 'interface'}"
        return f"static {real} {mapped or real}"

    def _destination(self, rule: NatRule) -> str | None:
        """Traduction de destination (vide s'il n'y en a pas, ``None`` si elle est impossible)."""
        if rule.original_destinations == ANY and rule.translated_destination_id is None:
            return ""
        mapped = self._operand(rule.original_destinations)
        target = rule.translated_destination_id
        real = self._operand((target,)) if target is not None else mapped
        if mapped is None or real is None:
            return None
        return f"destination static {mapped} {real}"

    def _service(self, rule: NatRule) -> str | None:
        """``service D'ORIGINE TRADUIT`` : deux objets, jamais des groupes."""
        if rule.original_services == ANY and rule.translated_service_id is None:
            return ""
        if rule.original_services == ANY or len(rule.original_services) != 1:
            return None
        ids = (rule.original_services[0], rule.translated_service_id or rule.original_services[0])
        names = []
        for element_id in ids:
            words = self.objects.service_words((element_id,))
            if words is None or not words[0].startswith("object "):
                return None
            names.append(words[0].split()[1])
        return f"service {names[0]} {names[1]}"


def _unplaced(rule: NatRule) -> NatRule:
    """Règle sans place d'origine (les lignes sont régénérées)."""
    extensions = {k: v for k, v in rule.vendor_extensions.items() if k != "cisco.source"}
    return rule.model_copy(update={"vendor_extensions": extensions})


__all__ = ["NatWriter", "PolicyWriter"]
