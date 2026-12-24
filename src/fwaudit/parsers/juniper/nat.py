"""NAT Junos : statique, de destination et de source (ADR-0019).

L'équipement évalue le NAT statique, puis de destination, **avant** la politique, et le NAT de
source après. Dans chaque famille, il choisit le rule-set au contexte le plus précis (interface,
puis zone, puis instance de routage), quel que soit l'ordre du fichier : les règles sont rangées
dans cet ordre-là.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import AddressGroup, RefList
from fwaudit.model.policy import NatEvaluation, NatRule, NatRulebase, NatType, UnparsedBlock
from fwaudit.model.report import Severity
from fwaudit.parsers.juniper.builder import ContextBuilder, Ports
from fwaudit.parsers.juniper.objects import ObjectReader
from fwaudit.parsers.juniper.tree import Node, own_statements, take
from fwaudit.vendors.juniper import (
    BLOCK_NAT,
    EXT_APPROXIMATED,
    EXT_BLOCK,
    EXT_IMPLICIT,
    EXT_NAT_OFF,
    EXT_OPTIONS,
    EXT_POOL,
    EXT_RULE_SET,
    EXT_RULE_SET_ZONES,
    NAT_KINDS,
    PROTOCOLS,
    port_number,
)

ANY: Final = "any"
_PRECISION: Final = {"interface": 0, "zone": 1}
_ROUTING: Final = 2
_PORT_PROTOCOLS: Final = (6, 17)
_MATCH: Final = frozenset(
    {
        "source-address",
        "source-address-name",
        "destination-address",
        "destination-address-name",
        "source-port",
        "destination-port",
        "protocol",
        "application",
    }
)


@dataclass(frozen=True)
class _Side:
    """Contexte d'un rule-set d'un côté (``from`` ou ``to``)."""

    precision: int = 3
    zones: RefList = ANY
    names: tuple[str, ...] = ()
    note: str | None = None


@dataclass
class _RuleSet:
    """Rule-set et son contexte."""

    node: Node
    origin: _Side
    target: _Side


@dataclass
class _Pool:
    """Pool d'adresses de traduction."""

    address_id: str | None = None
    port: tuple[int, int] | None = None
    fixed_ports: bool = False
    options: list[str] = field(default_factory=list)
    note: str | None = None


@dataclass
class _Translation:
    """Traduction décrite par une règle."""

    nat_type: NatType
    fields: dict[str, object] = field(default_factory=dict)
    extensions: dict[str, JsonValue] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class NatReader:
    """Lecture du NAT d'un contexte."""

    def __init__(self, ctx: ContextBuilder, objects: ObjectReader) -> None:
        """Prépare la lecture."""
        self.ctx = ctx
        self.objects = objects
        self._pools: dict[tuple[str, str], _Pool] = {}

    def read(self) -> None:
        """Lit les trois familles, dans leur ordre d'évaluation."""
        root = self.ctx.root.find("security", "nat")
        if root is None or root.inactive:
            return
        for order, kind in enumerate(NAT_KINDS):
            family = root.get(kind)
            pools = [n for n in family.get("pool").active() if kind != "static"]
            for pool in pools:
                self._pools[kind, pool.word] = self._pool(kind, pool)
            rule_sets = [self._rule_set(node) for node in family.get("rule-set").active()]
            if not rule_sets and not pools:
                continue
            ordered = sorted(rule_sets, key=lambda r: (r.origin.precision, r.target.precision))
            rules = [rule for rule_set in ordered for rule in self._rules(kind, rule_set)]
            heads = [
                s
                for rule_set in rule_sets
                for s in own_statements([rule_set.node], list(_rule_nodes(rule_set.node)))
            ]
            extensions = take([*own_statements(pools), *heads])
            before = kind != "source"
            self.ctx.nat_rulebases.append(
                NatRulebase(
                    id=self.ctx.make("nat_rulebase", kind),
                    name=f"nat {kind}",
                    evaluation=NatEvaluation.BEFORE_POLICY
                    if before
                    else NatEvaluation.AFTER_POLICY,
                    order=order,
                    rules=tuple(rules),
                    source_ref=self.ctx.state.source(own_statements([family])),
                    vendor_extensions=extensions,
                )
            )

    # --- Contexte d'un rule-set ----------------------------------------------------------------

    def _rule_set(self, node: Node) -> _RuleSet:
        return _RuleSet(node, self._side(node, "from"), self._side(node, "to"))

    def _side(self, node: Node, word: str) -> _Side:
        context = node.get(word)
        kind = next((c.word for c in context.active()), None)
        if kind is None:
            return _Side()
        names = tuple(context.values(kind))
        if kind == "zone":
            zones = tuple(self.ctx.zone(name) for name in names)
            return _Side(_PRECISION[kind], zones or ANY, names)
        note = f"{word} {kind} {' '.join(names)}"
        if kind == "interface":
            found = [self.ctx.interfaces.get(n if "." in n else f"{n}.0") for n in names]
            ids = [i.zone_id for i in found if i is not None and i.zone_id is not None]
            known = tuple(dict.fromkeys(ids)) if len(ids) == len(names) else ()
            return _Side(_PRECISION[kind], known or ANY, names, note)
        return _Side(_ROUTING, ANY, names, note)

    # --- Pools ---------------------------------------------------------------------------------

    def _pool(self, kind: str, node: Node) -> _Pool:
        """Adresses et ports d'un pool ; un pool illisible reste sans adresse."""
        pool = _Pool()
        members: list[str] = []
        try:
            for entry in _pool_addresses(node):
                members.append(self.ctx.literal(*entry[:2]))
            pool.port = _pool_port(node)
        except ValueError:
            pool.note = f"pool « {node.word} » non compris"
        for name in node.values("address-name"):
            members.append(self.objects.address(name))
        pool.fixed_ports = node.has("port", "no-translation")
        pool.options = [
            " ".join(p) for p in node.paths() if p and p[0] not in {"address", "description"}
        ]
        if node.has("host-address-base"):
            pool.note = f"pool « {node.word} » : décalage d'adresses (host-address-base)"
        if not members or pool.note:
            pool.note = pool.note or f"pool « {node.word} » sans adresse"
            return pool
        pool.address_id = members[0] if len(members) == 1 else None
        if pool.address_id is None:
            pool.address_id = self.ctx.make("address_group", "pool", kind, node.word)
            self.ctx.address_groups[pool.address_id] = AddressGroup(
                id=pool.address_id,
                name=node.word,
                member_ids=tuple(dict.fromkeys(members)),
                source_ref=self.ctx.state.source(own_statements([node])),
                vendor_extensions={EXT_IMPLICIT: True, EXT_POOL: kind},
            )
        return pool

    # --- Règles --------------------------------------------------------------------------------

    def _rules(self, kind: str, rule_set: _RuleSet) -> list[NatRule]:
        found = []
        for node in _rule_nodes(rule_set.node):
            if not any(s.verb == "set" for inner in node.walk() for s in inner.statements):
                continue
            try:
                found.append(self._rule(kind, rule_set, node))
            except ValueError as error:
                self._set_aside(kind, rule_set, node, str(error))
        return found

    def _rule(self, kind: str, rule_set: _RuleSet, node: Node) -> NatRule:
        """Règle NAT.

        Raises:
            ValueError: critère ou traduction non compris.
        """
        match = node.get("match")
        unknown = [n.word for n in match.active() if n.word not in _MATCH]
        if unknown:
            msg = f"critère « {unknown[0]} » non compris"
            raise ValueError(msg)
        translation = {
            "static": self._static,
            "destination": self._destination,
            "source": self._source,
        }[kind](node, match, rule_set)
        name = rule_set.node.word
        zones: list[JsonValue] = [list(rule_set.origin.names), list(rule_set.target.names)]
        notes = [
            *(side.note for side in (rule_set.origin, rule_set.target) if side.note),
            *translation.notes,
        ]
        extensions = {
            **take(own_statements([node])),
            **translation.extensions,
            EXT_RULE_SET: name,
            EXT_RULE_SET_ZONES: zones,
        }
        if notes:
            extensions[EXT_APPROXIMATED] = list(dict.fromkeys(notes))
        values: dict[str, object] = {
            "source_zones": rule_set.origin.zones,
            "destination_zones": rule_set.target.zones,
            "original_sources": self._refs(match, "source-address"),
            "original_destinations": self._refs(match, "destination-address"),
            "original_services": self._services(match),
            **translation.fields,
        }
        return NatRule.model_validate(
            {
                "id": self.ctx.make("nat_rule", kind, name, node.word),
                "name": node.word,
                "enabled": not node.inactive,
                "nat_type": translation.nat_type,
                "comment": node.value("description"),
                "source_ref": self.ctx.state.source(own_statements([node])),
                "vendor_extensions": extensions,
                **values,
            }
        )

    def _refs(self, match: Node, word: str) -> RefList:
        found = [self.ctx.literal(value) for value in match.values(word) if value != "any-unicast"]
        found.extend(self.objects.address(name) for name in match.values(f"{word}-name"))
        return tuple(dict.fromkeys(found)) or ANY

    def _services(self, match: Node) -> RefList:
        """Services visés : applications, ou protocoles et ports."""
        names = [n for n in match.values("application") if n != ANY]
        if names:
            return tuple(dict.fromkeys(self.objects.application(name) for name in names))
        destinations, sources = _ports(match, "destination-port"), _ports(match, "source-port")
        numbers = [_protocol(word) for word in match.values("protocol")]
        if not numbers and (destinations or sources):
            numbers = list(_PORT_PROTOCOLS)
        found = [self.ctx.service(number, destinations, sources) for number in numbers]
        return tuple(dict.fromkeys(found)) or ANY

    def _static(self, node: Node, match: Node, rule_set: _RuleSet) -> _Translation:
        """NAT statique : une correspondance dans les deux sens, vue depuis la zone d'entrée."""
        then = node.get("then", "static-nat")
        prefix, name = then.value("prefix"), then.value("prefix-name")
        public = self._refs(match, "destination-address")
        if (prefix is None and name is None) or public == ANY:
            msg = "traduction statique non comprise (NAT64, NPTv6 ou adresse absente)"
            raise ValueError(msg)
        real = self.ctx.literal(prefix) if prefix else self.objects.address(str(name))
        notes = [f"static-nat {w}" for w in then.values() if w not in {"prefix", "prefix-name"}]
        if any("routing-instance" in path for path in then.paths()):
            notes.append("autre instance de routage")
        mapped = _mapped_port(then)
        ports = _ports(match, "destination-port")
        if mapped or ports:
            fields: dict[str, object] = {"translated_destination_id": real}
            if mapped:
                fields["translated_service_id"] = self._translated_port(match, mapped, notes)
            notes.append("traduction statique d'un port, valable aussi en sortie")
            return _Translation(NatType.DESTINATION, fields, {}, notes)
        fields = {
            "source_zones": ANY,
            "destination_zones": rule_set.origin.zones,
            "original_sources": (real,),
            "original_destinations": self._refs(match, "source-address"),
            "translated_source_id": public[0],
        }
        return _Translation(NatType.BIDIRECTIONAL, fields, {}, notes)

    def _translated_port(self, match: Node, port: tuple[int, int], notes: list[str]) -> str:
        """Service traduit ; sans protocole précisé, Junos traduit TCP et UDP."""
        numbers = [_protocol(word) for word in match.values("protocol")]
        if len(numbers) != 1:
            notes.append("port traduit pour plusieurs protocoles")
        return self.ctx.service(numbers[0] if numbers else PROTOCOLS["tcp"], (port,))

    def _destination(self, node: Node, match: Node, _rule_set: _RuleSet) -> _Translation:
        then = node.get("then", "destination-nat")
        if then.has("off"):
            return _Translation(NatType.DESTINATION, {}, {EXT_NAT_OFF: True})
        pool = self._pool_of("destination", then)
        notes: list[str] = []
        fields: dict[str, object] = {"translated_destination_id": pool.address_id}
        if pool.port is not None:
            fields["translated_service_id"] = self._translated_port(match, pool.port, notes)
        return _Translation(NatType.DESTINATION, fields, {}, notes)

    def _source(self, node: Node, _match: Node, _rule_set: _RuleSet) -> _Translation:
        then = node.get("then", "source-nat")
        if then.has("off"):
            return _Translation(NatType.STATIC, {}, {EXT_NAT_OFF: True})
        if then.has("interface"):
            return _Translation(NatType.SOURCE)
        pool = self._pool_of("source", then)
        nat_type = NatType.DYNAMIC if pool.fixed_ports else NatType.SOURCE
        options: dict[str, JsonValue] = {EXT_OPTIONS: list(pool.options)} if pool.options else {}
        return _Translation(nat_type, {"translated_source_id": pool.address_id}, options)

    def _pool_of(self, kind: str, then: Node) -> _Pool:
        """Pool cité par une règle.

        Raises:
            ValueError: traduction inconnue, pool absent ou illisible.
        """
        name = then.value("pool")
        pool = self._pools.get((kind, name or ""))
        if name is None or pool is None or pool.address_id is None:
            reason = pool.note if pool is not None else f"pool « {name} » non défini"
            raise ValueError(reason if name else "traduction absente ou non comprise")
        return pool

    def _set_aside(self, kind: str, rule_set: _RuleSet, node: Node, reason: str) -> None:
        """Règle illisible : conservée telle quelle, jamais interprétée."""
        statements = own_statements([node])
        element_id = self.ctx.make("unparsed", "nat", kind, rule_set.node.word, node.word)
        self.ctx.unparsed.append(
            UnparsedBlock(
                id=element_id,
                name=f"règle NAT {node.word}",
                text="\n".join(s.text for s in statements if s.group is None) or node.word,
                reason=f"règle NAT non comprise ({reason})",
                source_ref=self.ctx.state.source(statements),
                vendor_extensions={**take(statements), EXT_BLOCK: BLOCK_NAT},
            )
        )
        self.ctx.state.issue(
            Severity.BLOCKING,
            "nat.unreadable",
            f"NAT {kind}, rule-set « {rule_set.node.word} », règle « {node.word} » : {reason}. "
            "Elle n'est pas analysée ; elle est conservée telle quelle.",
            element_id,
        )


# --- Valeurs -----------------------------------------------------------------------------------


def _rule_nodes(node: Node) -> list[Node]:
    """Règles d'un rule-set, désactivées comprises."""
    found = node.find("rule")
    return list(found.children.values()) if found is not None else []


def _protocol(word: str) -> int:
    return PROTOCOLS[word] if word in PROTOCOLS else int(word)


def _ports(node: Node, word: str) -> Ports:
    """Ports ``80`` et plages ``80 to 90`` d'un critère.

    Raises:
        ValueError: port non compris.
    """
    found = []
    for first in node.get(word).active():
        last = first.value("to") or first.word
        found.append((port_number(first.word), port_number(last)))
    return tuple(found)


def _mapped_port(then: Node) -> tuple[int, int] | None:
    """Port réel d'une traduction statique (``mapped-port 8080`` ou ``8080 to 8090``)."""
    for path in then.paths():
        if "mapped-port" in path:
            return _range(path[path.index("mapped-port") + 1 :])
    return None


def _range(words: list[str]) -> tuple[int, int] | None:
    numbers = [port_number(word) for word in words if word != "to"]
    return (numbers[0], numbers[-1]) if numbers else None


def _pool_addresses(node: Node) -> list[tuple[str, str | None]]:
    """Adresses d'un pool : préfixes, ou plages ``X to Y``."""
    found: list[tuple[str, str | None]] = []
    for address in node.get("address").active():
        if address.word not in {"port", "to"}:
            found.append((address.word, address.value("to")))
    last = node.value("address", "to")
    if last and found:  # « address X » et « address to Y » sur deux lignes
        found[-1] = (found[-1][0], last)
    return found


def _pool_port(node: Node) -> tuple[int, int] | None:
    """Port d'un pool de destination, écrit seul ou à la suite de l'adresse."""
    for path in node.get("address").paths():
        if "port" in path:
            return _range(path[path.index("port") + 1 :])
    return None
