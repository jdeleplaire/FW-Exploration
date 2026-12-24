"""NAT ASA/FTD (8.3 et suivantes) vers le NIR (ADR-0018).

Ordre d'évaluation : NAT « twice » (section 1), NAT d'objet (section 2, triée par l'équipement),
puis NAT « after-auto » (section 3). Le côté **réel** est la source d'origine de la règle.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.model.objects import RefList
from fwaudit.model.policy import NatEvaluation, NatRule, NatRulebase, NatType
from fwaudit.model.report import Severity
from fwaudit.parsers.cisco.blocks import Block
from fwaudit.parsers.cisco.builder import ContextBuilder, source_ext
from fwaudit.parsers.cisco.objects import ObjectReader, Words, reason
from fwaudit.vendors.cisco import (
    EXT_NAT_MAPPED,
    EXT_NAT_OBJECT,
    EXT_OPTIONS,
    port_number,
    protocol_number,
)

ANY: Final = "any"
SECTION_MANUAL: Final = "manuel"
SECTION_OBJECT: Final = "objet"
SECTION_AFTER: Final = "after-auto"
SECTIONS: Final = (SECTION_MANUAL, SECTION_OBJECT, SECTION_AFTER)
_FLAGS: Final = frozenset(
    {"dns", "no-proxy-arp", "route-lookup", "unidirectional", "net-to-net", "extended", "flat"}
    | {"round-robin", "include-reserve", "block-allocation", "preserve-untranslated"}
)
_POOL_FLAGS: Final = frozenset({"extended", "flat", "round-robin", "include-reserve"})


@dataclass
class Draft:
    """Règle NAT en cours de lecture."""

    section: str
    dynamic: bool = False
    zones: tuple[RefList, RefList] = (ANY, ANY)
    sources: RefList = ANY
    destinations: RefList = ANY
    services: RefList = ANY
    translated_source: str | None = None
    translated_destination: str | None = None
    translated_service: str | None = None
    mapped: list[str] = field(default_factory=list)  # interface, pat-pool…
    options: list[str] = field(default_factory=list)
    enabled: bool = True
    comment: str | None = None
    object_name: str | None = None


class NatReader:
    """Lecture des commandes ``nat``."""

    def __init__(self, ctx: ContextBuilder, objects: ObjectReader) -> None:
        """Prépare la lecture des règles du contexte ``ctx``."""
        self.ctx = ctx
        self.objects = objects

    def read(self, blocks: list[Block]) -> None:
        """Construit une base NAT par section non vide."""
        found: dict[str, list[NatRule]] = {section: [] for section in SECTIONS}
        for block in blocks:
            words = block.words
            is_object = words[:2] == ["object", "network"] and any(
                child.split()[0] == "nat" for child in block.children
            )
            if words[0] != "nat" and not is_object:
                continue
            try:
                draft = self._object_nat(block) if is_object else self._twice(Words(words[1:]))
            except (ValueError, KeyError) as error:
                self.ctx.state.issue(
                    Severity.WARNING,
                    "nat.unreadable",
                    f"Règle NAT ligne {block.line} non comprise ({reason(error)}) : conservée "
                    "telle quelle.",
                )
                continue
            found[draft.section].append(self._rule(draft, block, len(found[draft.section]) + 1))
        found[SECTION_OBJECT].sort(key=self._object_order)
        for order, section in enumerate(SECTIONS):
            if found[section]:
                self.ctx.nat_rulebases.append(
                    NatRulebase(
                        id=self.ctx.make("nat_rulebase", section),
                        name=f"NAT {section}",
                        evaluation=NatEvaluation.BEFORE_POLICY,
                        order=order,
                        rules=tuple(found[section]),
                    )
                )

    def _object_order(self, rule: NatRule) -> tuple[int, int, int, str]:
        """Ordre de la section 2 : statique d'abord, puis le plus précis, l'adresse, le nom."""
        size, lowest = 2**128, 0
        obj = self.ctx.addresses.get(rule.original_sources[0])
        if obj is not None:
            value = obj.to_set()
            intervals = value.v4.intervals or value.v6.intervals
            if intervals:
                size = sum(end - start + 1 for start, end in intervals)
                lowest = intervals[0][0]
        name = str(rule.vendor_extensions.get(EXT_NAT_OBJECT, ""))
        return (rule.nat_type is NatType.DYNAMIC, size, lowest, name)

    def _rule(self, draft: Draft, block: Block, number: int) -> NatRule:
        extensions = source_ext([block])
        values: dict[str, JsonValue] = {
            EXT_NAT_MAPPED: list(draft.mapped),
            EXT_OPTIONS: list(draft.options),
            EXT_NAT_OBJECT: draft.object_name,
        }
        extensions.update({key: value for key, value in values.items() if value})
        nat_type = NatType.BIDIRECTIONAL
        if draft.dynamic:
            nat_type = NatType.DYNAMIC
        elif "unidirectional" in draft.options:
            nat_type = NatType.STATIC
        name = f"objet {draft.object_name}" if draft.object_name else f"{draft.section} #{number}"
        return NatRule(
            id=self.ctx.make("nat_rule", draft.section, str(number)),
            name=name,
            enabled=draft.enabled,
            nat_type=nat_type,
            source_zones=draft.zones[0],
            destination_zones=draft.zones[1],
            original_sources=draft.sources,
            original_destinations=draft.destinations,
            original_services=draft.services,
            translated_source_id=draft.translated_source,
            translated_destination_id=draft.translated_destination,
            translated_service_id=draft.translated_service,
            comment=draft.comment,
            source_ref=self.ctx.state.source([block]),
            vendor_extensions=extensions,
        )

    # --- Lecture -------------------------------------------------------------------------------

    def _zones(self, words: Words) -> tuple[RefList, RefList]:
        """``(interface réelle,interface traduite)``, absent si « any,any »."""
        if not words.peek().startswith("("):
            return ANY, ANY
        text = words.next()
        while not text.endswith(")"):
            text += words.next()
        real, mapped = text.strip("()").split(",")
        return self._zone(real), self._zone(mapped)

    def _zone(self, name: str) -> RefList:
        if name == ANY:
            return ANY
        if name not in self.ctx.zones:
            msg = f"interface « {name} » inconnue"
            raise ValueError(msg)
        return (self.ctx.zones[name].id,)

    def _mode(self, words: Words) -> bool:
        """Vrai pour une traduction dynamique.

        Raises:
            ValueError: mode inconnu.
        """
        mode = words.next()
        if mode not in {"static", "dynamic"}:
            msg = f"mode NAT non reconnu : {mode}"
            raise ValueError(msg)
        return mode == "dynamic"

    def _address(self, word: str) -> str:
        """Objet, ou adresse écrite en clair (NAT d'objet)."""
        try:
            ipaddress.ip_address(word)
        except ValueError:
            return self.objects.address(word)
        return self.ctx.literal_host(word)

    def _mapped(self, words: Words, draft: Draft) -> str | None:
        """Côté traduit de la source : objet, interface de sortie ou pool PAT."""
        target: str | None = None
        word = words.next()
        if word == "pat-pool":
            draft.mapped.append(word)
            target = self._address(words.next())
            while words.peek() in _POOL_FLAGS:
                draft.mapped.append(words.next())
        elif word == "interface":
            draft.mapped.append(word)
            if words.peek() == "ipv6":
                draft.mapped.append(words.next())
        elif word != ANY:
            target = self._address(word)
        if word != "interface" and words.peek() == "interface":  # repli sur l'interface
            draft.mapped.append(words.next())
        return target

    def _twice(self, words: Words) -> Draft:
        draft = Draft(SECTION_MANUAL)
        draft.zones = self._zones(words)
        if words.peek() == SECTION_AFTER:
            words.next()
            draft.section = SECTION_AFTER
        if words.next() != "source":
            msg = "syntaxe antérieure à ASA 8.3 ou inconnue"
            raise ValueError(msg)
        draft.dynamic = self._mode(words)
        real = words.next()
        draft.sources = ANY if real == ANY else (self._address(real),)
        draft.translated_source = self._mapped(words, draft)
        while words.peek():
            self._twice_option(words, draft)
        return draft

    def _twice_option(self, words: Words, draft: Draft) -> None:
        keyword = words.next()
        match keyword:
            case "destination":
                if words.next() != "static":
                    msg = "traduction de destination non statique"
                    raise ValueError(msg)
                mapped = words.next()
                if mapped == "interface":
                    interface = draft.zones[0]
                    if interface == ANY:
                        msg = "destination « interface » sans interface réelle"
                        raise ValueError(msg)
                    name = next(z.name for z in self.ctx.zones.values() if z.id == interface[0])
                    draft.destinations = (self.objects.interface_address(name),)
                elif mapped != ANY:
                    draft.destinations = (self._address(mapped),)
                real = words.next()
                draft.translated_destination = None if real == ANY else self._address(real)
            case "service":
                first, second = words.next(), words.next()
                draft.services = ANY if first == ANY else (self.objects.service(first),)
                draft.translated_service = None if second == ANY else self.objects.service(second)
            case "description":
                draft.comment = " ".join(words.rest())
            case "inactive":
                draft.enabled = False
            case _ if keyword in _FLAGS:
                draft.options.append(keyword)
            case _:
                msg = f"option NAT non reconnue : {keyword}"
                raise ValueError(msg)

    def _object_nat(self, block: Block) -> Draft:
        """``object network X`` / ``nat (a,b) static|dynamic …`` (section 2)."""
        name = Words(block.words[2:]).next()
        words = Words(block.children[0].split()[1:])
        draft = Draft(SECTION_OBJECT, object_name=name)
        draft.zones = self._zones(words)
        draft.dynamic = self._mode(words)
        draft.sources = (self.objects.address(name),)
        draft.translated_source = self._mapped(words, draft)
        while words.peek():
            keyword = words.next()
            if keyword == "service":
                protocol = protocol_number(words.next())
                real = port_number(words.next(), protocol)
                mapped = port_number(words.next(), protocol)
                draft.services = (self.ctx.service(protocol, [(real, real)]),)
                draft.translated_service = self.ctx.service(protocol, [(mapped, mapped)])
            elif keyword in _FLAGS:
                draft.options.append(keyword)
            else:
                msg = f"option NAT non reconnue : {keyword}"
                raise ValueError(msg)
        return draft
