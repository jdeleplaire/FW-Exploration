"""Rendu Junos du NAT : statique, de destination et de source (ADR-0019).

Junos sépare les trois familles et range les règles par rule-set, un par contexte de zones. Les
règles d'un autre constructeur sont réparties en rule-sets qui ne se recouvrent jamais : chaque
paire de zones reçoit, dans l'ordre d'origine, exactement les règles qui la concernaient.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    RefList,
    ServiceGroup,
    ServiceObject,
)
from fwaudit.model.policy import NatRule, NatRulebase, NatType
from fwaudit.model.report import Severity
from fwaudit.model.services import PORT_PROTOCOLS
from fwaudit.renderers.juniper.state import (
    ANY,
    Output,
    Section,
    Words,
    clean_name,
    distinct,
    text_words,
)
from fwaudit.vendors.juniper import (
    EXT_NAT_OFF,
    EXT_RULE_SET,
    EXT_RULE_SET_ZONES,
    NAT_KINDS,
    PROTOCOL_NAMES,
    source_lines,
)

_NAT: Final = ("security", "nat")
#: Nombre de préfixes au-delà duquel une règle n'est plus écrite.
MAX_PREFIXES: Final = 256
_FAMILIES: Final = {
    NatType.SOURCE: "source",
    NatType.DYNAMIC: "source",
    NatType.STATIC: "source",
    NatType.DESTINATION: "destination",
    NatType.BIDIRECTIONAL: "static",
}


class Unconvertible(Exception):  # noqa: N818 - signal interne, jamais montré comme une erreur
    """Règle sans équivalent Junos direct."""


@dataclass
class _Rule:
    """Règle prête à écrire.

    Attributes:
        rule: règle d'origine.
        name: nom Junos.
        tails: fins de commande après ``rule <nom>``.
        origins: zones d'entrée.
        targets: zones de sortie (famille source seulement).
    """

    rule: NatRule
    name: str
    tails: list[Words]
    origins: tuple[str, ...]
    targets: tuple[str, ...]


@dataclass
class _Family:
    """Règles d'une famille et noms déjà pris."""

    kind: str
    rules: list[_Rule] = field(default_factory=list)
    names: set[str] = field(default_factory=set)


class NatWriter:
    """Écriture des règles NAT d'un contexte."""

    def __init__(self, output: Output) -> None:
        """Prépare l'écriture."""
        self.output = output
        self._pools: dict[tuple[str, str], str] = {}
        self._families = {kind: _Family(kind) for kind in NAT_KINDS}
        self._zones = tuple(output.name(z.id) for z in output.context.zones)

    def write(self) -> None:
        """Écrit les bases NAT : lignes d'origine, puis règles modifiées ou nouvelles."""
        for rulebase in sorted(self.output.context.nat_rulebases, key=lambda rb: rb.order):
            self.output.original(rulebase, Section.NAT)
            for rule in rulebase.rules:
                if self.output.unchanged(rule):
                    self.output.original(rule, Section.NAT)
                else:
                    self._plan(rulebase, rule)
        written = [family for family in self._families.values() if family.rules]
        for family in written:
            self._write_family(family)
        if written:
            self._report(written)

    def _report(self, written: list[_Family]) -> None:
        state, name = self.output.state, self.output.context.name
        state.issue(
            Severity.WARNING,
            "nat.proxy_arp",
            f"« {name} » : si une adresse traduite appartient au réseau d'une interface du SRX, "
            "ajouter « security nat proxy-arp » pour qu'il y réponde.",
        )
        if len(written) > 1 or self.output.native:
            state.issue(
                Severity.WARNING,
                "nat.families",
                f"« {name} » : Junos évalue séparément le NAT statique, de destination et de "
                "source. Vérifier les règles NAT qui s'excluaient par leur ordre.",
            )

    # --- Préparation d'une règle ---------------------------------------------------------------

    def _plan(self, rulebase: NatRulebase, rule: NatRule) -> None:
        """Prépare une règle modifiée ou nouvelle, ou signale qu'elle n'est pas convertible."""
        try:
            kind = self._family(rule)
            planned = getattr(self, f"_{kind}")(rule)
            zones = [self._zone_names(z) for z in (rule.source_zones, rule.destination_zones)]
        except Unconvertible as error:
            self.output.state.issue(
                Severity.LOSS,
                "nat.unconverted",
                f"Règle NAT « {rule.name} » ({rulebase.name}) sans équivalent Junos direct "
                f"({error}) : non écrite.",
                rule.id,
            )
            return
        family = self._families[kind]
        origins, targets = zones if kind != "static" else (zones[1], ())
        if kind == "destination":
            if rule.destination_zones != ANY and not self.output.native:
                self.output.state.issue(
                    Severity.WARNING,
                    "nat.destination_zone",
                    f"Règle NAT « {rule.name} » : Junos ne connaît pas encore la zone de "
                    "destination à ce stade, ce critère n'est pas écrit.",
                    rule.id,
                )
            targets = ()
        comment = [("description", text_words(rule.comment))] if rule.comment else []
        for tails in planned:
            own = (
                rule.name
                if EXT_RULE_SET in rule.vendor_extensions
                else clean_name(rule.name, strict=True)
            )
            name = distinct(own, family.names)
            family.names.add(name)
            family.rules.append(_Rule(rule, name, [*comment, *tails], origins, targets))

    def _family(self, rule: NatRule) -> str:
        if rule.translated_source_id is not None and rule.translated_destination_id is not None:
            msg = "traduction double, à écrire en deux règles"
            raise Unconvertible(msg)
        if rule.nat_type is NatType.STATIC and rule.translated_destination_id is not None:
            return "destination"
        return _FAMILIES[rule.nat_type]

    def _zone_names(self, zones: RefList) -> tuple[str, ...]:
        """Zones d'un côté ; « any » désigne toutes les zones du contexte."""
        found = self._zones if zones == ANY else tuple(self.output.name(z) for z in zones)
        if not found:
            msg = "aucune zone dans la configuration"
            raise Unconvertible(msg)
        return found

    def _source(self, rule: NatRule) -> list[list[Words]]:
        """NAT de source : interface, pool ou exemption."""
        match = [("match", "source-address", p) for p in self._prefixes(rule.original_sources)]
        targets = self._prefixes(rule.original_destinations, default=False)
        match.extend(("match", "destination-address", p) for p in targets)
        target = rule.translated_source_id
        if target is None:
            exempt = rule.nat_type is NatType.STATIC or EXT_NAT_OFF in rule.vendor_extensions
            word = "off" if exempt else "interface"
            then: Words = ("then", "source-nat", word)
        else:
            if rule.nat_type is NatType.STATIC and not self._one_to_one(rule):
                msg = "traduction un pour un d'un réseau, dans un seul sens"
                raise Unconvertible(msg)
            fixed = rule.nat_type in {NatType.STATIC, NatType.DYNAMIC}
            then = ("then", "source-nat", "pool", self._pool("source", target, fixed=fixed))
        return [[*match, *ports, then] for ports in self._service_matches(rule.original_services)]

    def _one_to_one(self, rule: NatRule) -> bool:
        """Vrai pour la traduction d'une adresse unique en une adresse unique."""
        sides = (rule.original_sources, (rule.translated_source_id or "",))
        return all(len(p) == 1 and _is_host(p[0]) for p in map(self._prefixes, sides))

    def _destination(self, rule: NatRule) -> list[list[Words]]:
        """NAT de destination : une règle Junos par adresse visée."""
        sources = self._prefixes(rule.original_sources, default=False)
        match = [("match", "source-address", p) for p in sources]
        targets = self._prefixes(rule.original_destinations)
        if rule.translated_destination_id is None:
            then: Words = ("then", "destination-nat", "off")
        else:
            real = self._prefixes((rule.translated_destination_id,))
            if len(targets) > 1 and not (len(real) == 1 and _is_host(real[0])):
                msg = "plusieurs adresses vers plusieurs adresses"
                raise Unconvertible(msg)
            port = self._translated_port(rule)
            pool = self._pool("destination", rule.translated_destination_id, port=port)
            then = ("then", "destination-nat", "pool", pool)
        return [
            [*match, ("match", "destination-address", target), *ports, then]
            for target in targets
            for ports in self._service_matches(rule.original_services)
        ]

    def _translated_port(self, rule: NatRule) -> int | None:
        """Port réel, s'il diffère du port visé."""
        if rule.translated_service_id is None:
            return None
        ranges = {
            (r.start, r.end)
            for leaf in self._leaves((rule.translated_service_id,))
            for r in leaf.destination_ports
        }
        wanted = {
            (r.start, r.end)
            for leaf in (
                self._leaves(rule.original_services) if rule.original_services != ANY else ()
            )
            for r in leaf.destination_ports
        }
        if ranges == wanted:
            return None
        if len(ranges) != 1 or len(wanted) != 1:
            msg = "traduction de plusieurs ports"
            raise Unconvertible(msg)
        ((first, last),) = ranges
        if first != last or any(a != b for a, b in wanted):
            msg = "traduction d'une plage de ports"
            raise Unconvertible(msg)
        return first

    def _static(self, rule: NatRule) -> list[list[Words]]:
        """NAT statique : l'adresse publique visée, puis l'adresse réelle."""
        if rule.translated_source_id is None or rule.original_services != ANY:
            msg = "traduction dans les deux sens incomplète ou limitée à un port"
            raise Unconvertible(msg)
        public = self._prefixes((rule.translated_source_id,))
        real = self._prefixes(rule.original_sources)
        if len(public) != 1 or len(real) != 1 or _length(public[0]) != _length(real[0]):
            msg = "adresses réelle et publique de tailles différentes"
            raise Unconvertible(msg)
        peers = self._prefixes(rule.original_destinations, default=False)
        match = [("match", "source-address", p) for p in peers]
        destination = ("match", "destination-address", public[0])
        return [[*match, destination, ("then", "static-nat", "prefix", real[0])]]

    # --- Valeurs -------------------------------------------------------------------------------

    def _prefixes(self, refs: RefList, *, default: bool = True) -> list[str]:
        """Préfixes couvrant exactement des adresses (une règle NAT Junos les cite en clair)."""
        if refs == ANY:
            return ["0.0.0.0/0"] if default else []
        found = [prefix for ref in refs for prefix in self._element_prefixes(ref)]
        if not found or len(found) > MAX_PREFIXES:
            msg = "adresses vides ou trop morcelées"
            raise Unconvertible(msg)
        return list(dict.fromkeys(found))

    def _element_prefixes(self, element_id: str) -> list[str]:
        element = self.output.elements[element_id]
        if isinstance(element, AddressGroup) and element.dynamic_filter is None:
            return [p for member in element.member_ids for p in self._element_prefixes(member)]
        if isinstance(element, AddressObject):
            value = element.value or ""
            if element.kind is AddressKind.ANY:
                return ["0.0.0.0/0"]
            if element.kind in {AddressKind.HOST, AddressKind.NETWORK}:
                return [str(ipaddress.ip_network(value))]
            if element.kind is AddressKind.RANGE:
                bounds = [ipaddress.ip_address(v) for v in (value, element.value_end or "")]
                networks = ipaddress.summarize_address_range(bounds[0], bounds[1])
                return [str(network) for network in networks]
        msg = f"adresse « {element.name} » sans préfixe"
        raise Unconvertible(msg)

    def _leaves(self, refs: Sequence[str]) -> list[ServiceObject]:
        found: list[ServiceObject] = []
        for ref in refs:
            element = self.output.elements[ref]
            if isinstance(element, ServiceObject):
                found.append(element)
            elif isinstance(element, ServiceGroup):
                found.extend(self._leaves(element.member_ids))
        return found

    def _service_matches(self, refs: RefList) -> list[list[Words]]:
        """Critères de protocole et de ports : une règle Junos par protocole."""
        if refs == ANY:
            return [[]]
        leaves = self._leaves(refs)
        if not leaves or any(s.icmp_type is not None or s.source_ports for s in leaves):
            msg = "service vide, port source ou type ICMP"
            raise Unconvertible(msg)
        found: dict[int, list[Words]] = {}
        for leaf in leaves:
            ports = found.setdefault(leaf.protocol, [])
            for r in leaf.destination_ports if leaf.protocol in PORT_PROTOCOLS else ():
                span = (str(r.start),) if r.start == r.end else (str(r.start), "to", str(r.end))
                ports.append(("match", "destination-port", *span))
        return [
            [("match", "protocol", PROTOCOL_NAMES.get(protocol, str(protocol))), *ports]
            for protocol, ports in found.items()
        ]

    def _pool(
        self, kind: str, element_id: str, *, port: int | None = None, fixed: bool = False
    ) -> str:
        """Pool d'adresses de traduction, créé une fois par adresse et par usage."""
        key = (kind, f"{element_id}/{port}/{fixed}")
        if key not in self._pools:
            element = self.output.elements[element_id]
            addresses: list[Words] = []
            if isinstance(element, AddressObject) and element.kind is AddressKind.RANGE:
                size = 128 if ":" in (element.value or "") else 32
                span = (f"{element.value}/{size}", "to", f"{element.value_end}/{size}")
                addresses.append(("address", *span))
            else:
                addresses.extend(("address", prefix) for prefix in self._prefixes((element_id,)))
            if kind == "destination" and len(addresses) != 1:
                msg = "plusieurs adresses réelles"
                raise Unconvertible(msg)
            if port is not None:
                addresses.append(("address", "port", str(port)))
            if fixed:
                addresses.append(("port", "no-translation"))
            taken = {name for (k, _), name in self._pools.items() if k == kind}
            suffix = f"-{port}" if port is not None else ""
            label = clean_name(f"fwaudit-{element.name}{suffix}", strict=True)
            self._pools[key] = distinct(label, taken)
            head = (*_NAT, kind, "pool", self._pools[key])
            for tail in addresses:
                self.output.line((*head, *tail), Section.NAT)
        return self._pools[key]

    # --- Rule-sets -----------------------------------------------------------------------------

    def _write_family(self, family: _Family) -> None:
        """Répartit les règles d'une famille en rule-sets, puis les écrit."""
        rest: list[_Rule] = []
        for planned in family.rules:
            if not self._in_place(family.kind, planned):
                rest.append(planned)
        for number, (origins, targets, rules) in enumerate(_partition(rest), 1):
            head = (*_NAT, family.kind, "rule-set", f"fwaudit-{family.kind}-{number}")
            for zone in origins:
                self.output.line((*head, "from", "zone", zone), Section.NAT)
            for zone in targets:
                self.output.line((*head, "to", "zone", zone), Section.NAT)
            for planned in rules:
                self._write_rule(head, planned, None)
        if rest and self.output.native:
            self.output.state.issue(
                Severity.BLOCKING,
                "nat.rule_set_overlap",
                f"NAT {family.kind} : règle(s) ajoutée(s) ou déplacée(s) dans de nouveaux "
                "rule-sets. Vérifier qu'aucun n'a les mêmes zones qu'un rule-set existant.",
            )

    def _in_place(self, kind: str, planned: _Rule) -> bool:
        """Réécrit une règle modifiée dans son rule-set, si ses zones n'ont pas changé."""
        extensions = planned.rule.vendor_extensions
        rule_set = extensions.get(EXT_RULE_SET)
        if not isinstance(rule_set, str) or not self.output.native:
            return False
        zones = [list(planned.origins), list(planned.targets)]
        if extensions.get(EXT_RULE_SET_ZONES) != zones:
            return False
        origin = self.output.path_of(planned.rule)
        if origin[2:3] != (kind,):
            return False
        place = min(rank for rank, _ in source_lines(planned.rule))
        self._write_rule((*_NAT, kind, "rule-set", rule_set), planned, place)
        return True

    def _write_rule(self, head: Words, planned: _Rule, place: float | None) -> None:
        path = (*head, "rule", planned.name)
        for tail in planned.tails:
            self.output.line((*path, *tail), Section.NAT, place)
        if not planned.rule.enabled:
            self.output.deactivate(path, Section.NAT)


def _partition(
    rules: list[_Rule],
) -> list[tuple[tuple[str, ...], tuple[str, ...], list[_Rule]]]:
    """Rule-sets disjoints : (zones d'entrée, zones de sortie, règles).

    Les paires de zones que concerne la même suite de règles partagent un rule-set.
    """
    pairs: dict[tuple[str, str], list[int]] = {}
    for position, planned in enumerate(rules):
        for origin in planned.origins:
            for target in planned.targets or ("",):
                pairs.setdefault((origin, target), []).append(position)
    by_origin: dict[tuple[str, tuple[int, ...]], list[str]] = {}
    for (origin, target), positions in pairs.items():
        by_origin.setdefault((origin, tuple(positions)), []).append(target)
    merged: dict[tuple[tuple[str, ...], tuple[int, ...]], list[str]] = {}
    for (origin, sequence), names in by_origin.items():
        merged.setdefault((tuple(names), sequence), []).append(origin)
    return [
        (tuple(origins), tuple(t for t in targets if t), [rules[p] for p in sequence])
        for (targets, sequence), origins in merged.items()
    ]


def _is_host(prefix: str) -> bool:
    network = ipaddress.ip_network(prefix)
    return network.prefixlen == network.max_prefixlen


def _length(prefix: str) -> tuple[int, int]:
    network = ipaddress.ip_network(prefix)
    return network.version, network.prefixlen
