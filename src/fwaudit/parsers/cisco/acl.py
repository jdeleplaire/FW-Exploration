"""Access-lists ASA et politique d'accès FTD (texte) vers le NIR (ADR-0018).

Seules les access-lists appliquées au trafic traversant (``access-group … in|out interface``,
``access-group … global``) deviennent des bases de règles ; les autres (VPN, classes de
trafic, plan de contrôle) sont conservées telles quelles. Une entrée non comprise n'est jamais
élargie ni ignorée : elle est conservée et signalée comme point bloquant.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import make_id
from fwaudit.model.objects import RefList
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
from fwaudit.parsers.cisco.blocks import Block
from fwaudit.parsers.cisco.builder import ContextBuilder, Range, source_ext
from fwaudit.parsers.cisco.objects import (
    PORT_OPERATORS,
    ObjectReader,
    Words,
    icmp_type,
    port_ranges,
    read_ports,
    reason,
)
from fwaudit.vendors.cisco import (
    ALL_PROTOCOLS,
    BLOCK_ACE,
    CONNECTION_LOG_LEVEL,
    DENY_LOG_LEVEL,
    EXT_ACL,
    EXT_APPROXIMATED,
    EXT_BLOCK,
    EXT_FALLS_THROUGH,
    EXT_GLOBAL_LOG,
    EXT_OPTIONS,
    EXT_POLICY,
    EXT_RULE_ID,
    EXT_SECTION,
    GROUP_NETWORK,
    GROUP_PROTOCOL,
    LOG_LEVELS,
    PROTOCOLS,
    protocol_number,
)

ANY: Final = "any"
ACTIONS: Final = {"permit": Action.ALLOW, "trust": Action.ALLOW, "deny": Action.DENY}
_LINE_RE: Final = re.compile(r"^access-list (\S+) (?:line \d+ )?(\S+)(?: (.*))?$")
_REMARK_RE: Final = re.compile(
    r"^rule-id (\d+): (?:(ACCESS|PREFILTER) POLICY: (.*?)(?: - (Mandatory|Default))?"
    r"|((?:L\d )?RULE): (.*))$"
)
#: Mots « cherchés mais absents du NIR » après source ou destination.
_IDENTITY: Final = frozenset({"user", "user-group", "object-group-user"})
_SGT: Final = frozenset({"security-group", "object-group-security"})


@dataclass
class RuleNames:
    """Nom et politique d'une règle FTD, d'après les remarques qui portent son identifiant."""

    name: str | None = None
    policy: str | None = None
    section: str | None = None
    inspected: bool = False  # décision finale prise par l'inspection (couche 7)


@dataclass
class Entry:
    """Entrée d'access-list : remarques qui la précèdent, puis la commande."""

    block: Block
    body: str
    remarks: list[tuple[Block, str]] = field(default_factory=list)


@dataclass
class AccessList:
    """Access-list relevée dans le fichier."""

    name: str
    entries: list[Entry] = field(default_factory=list)
    trailing: list[tuple[Block, str]] = field(default_factory=list)  # remarques finales
    readable: bool = True  # faux : type standard, ethertype ou webtype


@dataclass
class Match:
    """Critères lus d'une entrée."""

    source_zones: RefList = ANY
    destination_zones: RefList = ANY
    sources: RefList = ANY
    destinations: RefList = ANY
    services: RefList = ANY
    users: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Trailer:
    """Options en fin d'entrée."""

    log: LogSetting | None = None
    enabled: bool = True
    schedule: str | None = None
    rule_id: str | None = None
    options: list[str] = field(default_factory=list)


def read_access_lists(blocks: list[Block]) -> dict[str, AccessList]:
    """Relève les access-lists, remarques rattachées à l'entrée qui les suit."""
    found: dict[str, AccessList] = {}
    pending: dict[str, list[tuple[Block, str]]] = {}
    for block in blocks:
        match = _LINE_RE.match(block.head)
        if match is None:
            continue
        name, kind, body = match[1], match[2], match[3] or ""
        acl = found.setdefault(name, AccessList(name))
        if kind == "remark":
            pending.setdefault(name, []).append((block, body))
        elif kind in {"extended", "advanced"}:
            acl.entries.append(Entry(block, body, pending.pop(name, [])))
        elif kind in ACTIONS:  # « extended » omis
            acl.entries.append(Entry(block, f"{kind} {body}", pending.pop(name, [])))
        else:
            acl.readable = False
    for name, remarks in pending.items():
        found[name].trailing = remarks
    return found


class PolicyReader:
    """Lecture des access-lists appliquées par ``access-group``."""

    def __init__(
        self,
        ctx: ContextBuilder,
        objects: ObjectReader,
        schedules: dict[str, str],
        log_level: int | None,
    ) -> None:
        """Prépare la lecture.

        Args:
            ctx: contexte en cours.
            objects: objets et groupes du contexte.
            schedules: plages horaires, par nom.
            log_level: niveau des messages envoyés à un serveur syslog, ``None`` si aucun.
        """
        self.ctx = ctx
        self.objects = objects
        self.schedules = schedules
        self.log_level = log_level if log_level is not None else -1
        self.shared: set[str] = set()  # access-lists appliquées plusieurs fois

    def read(self, blocks: list[Block]) -> None:
        """Construit une base de règles par ``access-group``."""
        acls = read_access_lists(blocks)
        groups = [b for b in blocks if b.words[0] == "access-group"]
        applied = {}  # une seule access-list par interface et par sens : la dernière l'emporte
        for block in groups:
            binding = self._binding(block, acls)
            if binding is not None:
                applied[binding[1:]] = (block, binding)
        bindings = list(applied.values())
        has_global = any(scope is MatchScope.GLOBAL for _, (_, scope, _) in bindings)
        uses = Counter(acl.name for _, (acl, _, _) in bindings)
        self.shared = {name for name, count in uses.items() if count > 1}
        for block, (acl, scope, interface) in bindings:
            self._rulebase(block, acl, scope, interface, falls=has_global)

    def _binding(
        self, block: Block, acls: dict[str, AccessList]
    ) -> tuple[AccessList, MatchScope, str] | None:
        """Access-list, portée et interface d'un ``access-group`` ; ``None`` s'il est conservé."""
        words = block.words
        acl = acls.get(words[1]) if len(words) > 1 else None
        match words[2:]:
            case ["global"]:
                scope, interface = MatchScope.GLOBAL, ""
            case ["in", "interface", interface] | [
                "in",
                "interface",
                interface,
                "per-user-override",
            ]:
                scope = MatchScope.INTERFACE_IN
            case ["out", "interface", interface]:
                scope = MatchScope.INTERFACE_OUT
            case _:
                return None  # plan de contrôle : trafic destiné à l'équipement
        known = {i.name for i in self.ctx.interfaces if i.zone_id == self._zone_id(interface)}
        if acl is None or not acl.readable or (interface and not known):
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.access_group",
                f"« {block.head} » : access-list ou interface inconnue, politique non analysée.",
            )
            return None
        return acl, scope, interface

    def _zone_id(self, name: str) -> str | None:
        zone = self.ctx.zones.get(name)
        return zone.id if zone else None

    def _rulebase(
        self, block: Block, acl: AccessList, scope: MatchScope, interface: str, *, falls: bool
    ) -> None:
        extensions = source_ext([block])
        extensions[EXT_ACL] = acl.name
        if falls and scope is MatchScope.INTERFACE_IN:
            extensions[EXT_FALLS_THROUGH] = True
        name = f"{acl.name} ({interface or 'global'})"
        rulebase_id = self.ctx.make("rulebase", scope.value, interface, acl.name)
        prefix = acl.name
        if acl.name in self.shared:  # noms de règles distincts d'une interface à l'autre
            prefix = f"{acl.name}@{interface or 'global'}"
            prefix += "/out" if scope is MatchScope.INTERFACE_OUT else ""
        names = self._ftd_names(acl)
        rules = [
            rule
            for number, entry in enumerate(acl.entries, start=1)
            if (rule := self._rule(entry, number, acl, names, (rulebase_id, prefix))) is not None
        ]
        zone_id = self._zone_id(interface)
        if zone_id is not None:
            side = "source_zones" if scope is MatchScope.INTERFACE_IN else "destination_zones"
            rules = [r.model_copy(update={side: (zone_id,)}) for r in rules]
        interface_id = next((i.id for i in self.ctx.interfaces if i.zone_id == zone_id), None)
        self.ctx.rulebases.append(
            Rulebase(
                id=rulebase_id,
                name=name,
                match_scope=scope,
                order=len(self.ctx.rulebases),
                interface_id=interface_id if interface else None,
                implicit_action=Action.DENY,
                rules=tuple(unique_names(rules)),
                source_ref=self.ctx.state.source([block]),
                vendor_extensions=extensions,
            )
        )
        for remark, _ in acl.trailing:
            self._keep(remark, acl.name, "remarque sans entrée")

    def _ftd_names(self, acl: AccessList) -> dict[str, RuleNames]:
        """Noms des règles FTD, portés par les remarques « rule-id N: … »."""
        found: dict[str, RuleNames] = {}
        texts = [text for entry in acl.entries for _, text in entry.remarks]
        for match in filter(None, map(_REMARK_RE.match, texts)):
            names = found.setdefault(match[1], RuleNames())
            if match[2]:
                names.policy, names.section = match[3], match[4]
            else:
                names.name, names.inspected = match[6], match[5].startswith("L")
        if any(names.inspected for names in found.values()):
            self.ctx.state.issue(
                Severity.WARNING,
                "ftd.inspected_rules",
                "Des règles FTD sont décidées par l'inspection (couche 7) : la configuration de "
                "l'équipement les montre comme « permit » même si le FMC les bloque ensuite. "
                "Importer aussi le JSON du FMC pour auditer leur action réelle.",
            )
        return found

    def _rule(
        self,
        entry: Entry,
        number: int,
        acl: AccessList,
        names: dict[str, RuleNames],
        scope: tuple[str, str],
    ) -> SecurityRule | None:
        """Règle d'une entrée ; ``None`` (conservée, point bloquant) si elle est illisible."""
        words = Words(entry.body.split())
        try:
            action = ACTIONS[words.next()]
            match = self._match(words)
            trailer = self._trailer(words)
        except (ValueError, KeyError) as error:
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.unreadable",
                f"Access-list « {acl.name} », entrée {number} non comprise ({reason(error)}) : "
                "conservée telle quelle, à vérifier à la main.",
            )
            for block in [*(remark for remark, _ in entry.remarks), entry.block]:
                self._keep(block, acl.name, "entrée d'access-list non comprise")
            return None
        ftd = names.get(trailer.rule_id or "", RuleNames())
        comments = [text for _, text in entry.remarks if not _REMARK_RE.match(text)]
        extensions = source_ext([*(remark for remark, _ in entry.remarks), entry.block])
        self._describe(extensions, trailer, match, ftd)
        log = trailer.log
        if log is None:
            level = DENY_LOG_LEVEL if action is Action.DENY else CONNECTION_LOG_LEVEL
            log = LogSetting(at_end=trailer.rule_id is None and self.log_level >= level)
            if log.at_end:
                extensions[EXT_GLOBAL_LOG] = True
        return SecurityRule(
            id=make_id("rule", scope[0], str(number)),
            name=ftd.name or f"{scope[1]} #{number}",
            enabled=trailer.enabled,
            action=action,
            source_zones=match.source_zones,
            destination_zones=match.destination_zones,
            sources=match.sources,
            destinations=match.destinations,
            services=match.services,
            users=tuple(dict.fromkeys(match.users)) or ANY,
            schedule_id=trailer.schedule,
            log=log,
            address_space=AddressSpace.POST_NAT,
            comment="\n".join(comments) or None,
            source_ref=self.ctx.state.source([entry.block]),
            vendor_extensions=extensions,
        )

    @staticmethod
    def _describe(
        extensions: dict[str, JsonValue], trailer: Trailer, match: Match, ftd: RuleNames
    ) -> None:
        """Extensions d'une règle (valeurs absentes omises)."""
        values: dict[str, JsonValue] = {
            EXT_OPTIONS: list(trailer.options),
            EXT_APPROXIMATED: list(match.notes),
            EXT_RULE_ID: trailer.rule_id,
            EXT_POLICY: ftd.policy,
            EXT_SECTION: ftd.section,
        }
        extensions.update({key: value for key, value in values.items() if value})

    def _keep(self, block: Block, acl: str, why: str) -> None:
        """Conserve une ligne d'access-list, à sa place (une seule fois si l'ACL est partagée)."""
        element_id = self.ctx.make("unparsed", str(block.rank))
        if any(item.id == element_id for item in self.ctx.unparsed):
            return
        self.ctx.unparsed.append(
            UnparsedBlock(
                id=element_id,
                name=f"access-list {acl}",
                text=block.text,
                reason=why,
                source_ref=self.ctx.state.source([block]),
                vendor_extensions={**source_ext([block]), EXT_BLOCK: BLOCK_ACE, EXT_ACL: acl},
            )
        )

    # --- Critères ------------------------------------------------------------------------------

    def _match(self, words: Words) -> Match:
        found = Match()
        protocol = self._protocol(words)
        self._identity(words, found)
        found.source_zones = self._zone(words)
        found.sources = self._address(words)
        self._identity(words, found)
        source_ports = self._ports(words, protocol)
        self._identity(words, found)
        found.destination_zones = self._zone(words)
        found.destinations = self._address(words)
        self._identity(words, found)
        found.services = self._services(words, protocol, source_ports)
        return found

    def _protocol(self, words: Words) -> str | int:
        """Numéro de protocole, « ip », ou identifiant d'un objet ou groupe de services."""
        word = words.next()
        if word in {"object", "object-group"}:
            return self.objects.service(words.next())
        return ALL_PROTOCOLS if word == ALL_PROTOCOLS else protocol_number(word)

    def _identity(self, words: Words, found: Match) -> None:
        """Utilisateurs et étiquettes de sécurité (ces dernières ne sont pas modélisées)."""
        while words.peek() in _IDENTITY | _SGT:
            keyword = words.next()
            if keyword in _SGT:
                if keyword == "security-group":
                    words.next()  # name | tag
                words.next()
                found.notes.append("groupe de sécurité (SGT)")
            else:
                found.users.append(self.ctx.user(words.next()))

    def _zone(self, words: Words) -> RefList:
        """Interface FTD (``ifc <nom>``)."""
        if words.peek() != "ifc":
            return ANY
        words.next()
        return (self.ctx.zone(words.next()),)

    def _address(self, words: Words) -> RefList:
        if words.peek() == ANY:
            words.next()
            return ANY
        return (self.objects.read_address(words),)

    def _ports(self, words: Words, protocol: str | int) -> list[Range] | str:
        """Ports : plages, ou identifiant d'un groupe de services ; liste vide si absents."""
        if words.peek() in PORT_OPERATORS:
            return read_ports(words, protocol if isinstance(protocol, int) else None)
        if words.peek() == "object-group":
            name = words.peek(1)
            if self.objects.family_of(name) != GROUP_NETWORK:
                words.next()
                words.next()
                return self.objects.service(name)
        return []

    def _services(self, words: Words, protocol: str | int, sources: list[Range] | str) -> RefList:
        """Services d'une entrée, d'après son protocole, ses ports et son type ICMP."""
        if protocol in {PROTOCOLS["icmp"], PROTOCOLS["icmp6"]} and isinstance(protocol, int):
            return self._icmp(words, protocol)
        destinations = self._ports(words, protocol)
        if isinstance(protocol, str):
            if not sources and not destinations:
                whole = protocol == ALL_PROTOCOLS or self.objects.is_any(protocol)
                return ANY if whole else (protocol,)
            return self._grouped(protocol, sources, destinations)
        if not sources and isinstance(destinations, str):
            leaves = self.objects.leaves(destinations)
            if leaves and all(leaf.protocol == protocol for leaf in leaves):
                return (destinations,)  # groupe cité tel quel
        return (self._ports_service(protocol, sources, destinations),)

    def _grouped(
        self, protocol: str, sources: list[Range] | str, destinations: list[Range] | str
    ) -> RefList:
        """Ports associés à un groupe de protocoles (``object-group TCPUDP``)."""
        known = {rule_type.id: rule_type for rule_type in self.ctx.service_groups.values()}
        group = known.get(protocol)
        if group is None or self.objects.group_type(group.name) != GROUP_PROTOCOL:
            msg = "ports associés à un protocole qui n'en a pas"
            raise ValueError(msg)
        numbers = sorted({leaf.protocol for leaf in self.objects.leaves(protocol)})
        if not numbers:
            msg = "groupe de protocoles vide"
            raise ValueError(msg)
        if not sources and isinstance(destinations, str):
            leaves = {leaf.protocol for leaf in self.objects.leaves(destinations)}
            if leaves == set(numbers):
                self.ctx.cited.add(protocol)
                return (destinations,)
        self.ctx.cited.add(protocol)
        return tuple(self._ports_service(n, sources, destinations) for n in numbers)

    def _ports_service(
        self, protocol: int, sources: list[Range] | str, destinations: list[Range] | str
    ) -> str:
        return self.ctx.service(
            protocol, self._expand(sources, protocol), self._expand(destinations, protocol)
        )

    def _expand(self, ports: list[Range] | str, protocol: int) -> list[Range]:
        """Plages d'un groupe pour un protocole.

        Raises:
            ValueError: le groupe n'a aucun port pour ce protocole.
        """
        if not isinstance(ports, str):
            return ports
        self.ctx.cited.add(ports)
        leaves = [leaf for leaf in self.objects.leaves(ports) if leaf.protocol == protocol]
        found = [r for leaf in leaves for r in port_ranges(leaf.destination_ports)]
        if not found:
            msg = "groupe de ports sans port pour ce protocole"
            raise ValueError(msg)
        return list(dict.fromkeys(found))

    def _icmp(self, words: Words, protocol: int) -> RefList:
        following = words.peek()
        if following == "object-group":
            words.next()
            group = self.objects.service(words.next())
            leaves = self.objects.leaves(group)
            if not leaves or any(leaf.protocol != protocol for leaf in leaves):
                msg = "groupe ICMP d'un autre protocole"
                raise ValueError(msg)
            return (group,)
        if following in _TRAILER_WORDS or not following:
            return (self.ctx.service(protocol),)
        kind = icmp_type(words.next(), protocol)
        code = int(words.next()) if words.peek().isdigit() else None
        return (self.ctx.service(protocol, icmp=(kind, code)),)

    # --- Options de fin ------------------------------------------------------------------------

    def _trailer(self, words: Words) -> Trailer:
        found = Trailer()
        while words.peek():
            keyword = words.next()
            match keyword:
                case "log":
                    self._log(words, found)
                case "inactive":
                    found.enabled = False
                case "time-range":
                    found.schedule = self._schedule(words.next())
                case "rule-id":
                    found.rule_id = words.next()
                case "event-log":
                    found.log = _event_log(words.next())
                case _:
                    msg = f"option non reconnue : {keyword}"
                    raise ValueError(msg)
        return found

    def _schedule(self, name: str) -> str:
        if name not in self.schedules:
            msg = f"plage horaire « {name} » non définie ou illisible"
            raise ValueError(msg)
        return self.schedules[name]

    @staticmethod
    def _log(words: Words, found: Trailer) -> None:
        """``log [disable | default | <niveau>] [interval <s>]``."""
        following = words.peek()
        if following == "disable":
            words.next()
            found.log = LogSetting()
            found.options.append("log disable")
            return
        if following == "default":  # comportement sans le mot-clé « log »
            words.next()
            found.options.append("log default")
            return
        found.log = LogSetting(at_start=True, at_end=True)
        options = ["log"]
        if following in LOG_LEVELS or following.isdigit():
            options.append(words.next())
        if words.peek() == "interval":
            options.extend([words.next(), words.next()])
        if len(options) > 1:
            found.options.append(" ".join(options))


_TRAILER_WORDS: Final = frozenset({"log", "inactive", "time-range", "rule-id", "event-log"})


def _event_log(word: str) -> LogSetting:
    """Journalisation FTD : ``flow-start``, ``flow-end`` ou ``both``."""
    known = {
        "flow-start": LogSetting(at_start=True),
        "flow-end": LogSetting(at_end=True),
        "both": LogSetting(at_start=True, at_end=True),
    }
    return known[word]


def unique_names(rules: list[SecurityRule]) -> list[SecurityRule]:
    """Règles aux noms distincts : une règle FMC produit souvent plusieurs entrées."""
    counts = Counter(rule.name for rule in rules)
    seen: Counter[str] = Counter()
    result: list[SecurityRule] = []
    for rule in rules:
        if counts[rule.name] > 1:
            seen[rule.name] += 1
            result.append(rule.model_copy(update={"name": f"{rule.name} ({seen[rule.name]})"}))
        else:
            result.append(rule)
    return result
