"""Politique FortiOS vers le NIR : politiques de sécurité, IP virtuelles, NAT (ADR-0016).

* ``firewall policy`` devient **une** base de règles globale : FortiOS évalue les politiques dans
  l'ordre de la liste (premier correspondant), en filtrant sur les interfaces ou zones d'entrée et
  de sortie, puis refuse implicitement le reste.
* Une IP virtuelle (``firewall vip``) est à la fois l'adresse citée par la politique (adresse
  externe) et une traduction de destination évaluée **avant** la politique.
* ``set nat enable`` sur une politique est une traduction de source, évaluée **après** elle :
  elle devient une règle NAT déduite (extension ``fortinet.derived``), que le renderer n'écrit
  pas séparément.
"""

from __future__ import annotations

from collections.abc import Callable

from pydantic import JsonValue

from fwaudit.model.base import make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    PortRange,
    RefList,
    Schedule,
    ServiceObject,
)
from fwaudit.model.policy import (
    Action,
    LogSetting,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.fortinet.builder import ContextBuilder, with_extras
from fwaudit.parsers.fortinet.objects import entries, release
from fwaudit.vendors.fortinet import (
    ACTIONS,
    ALL,
    ALL_SERVICE,
    ANY,
    DISABLE,
    ENABLE,
    EXT_ACTION,
    EXT_ADDRESS_FAMILY,
    EXT_DERIVED,
    EXT_IMPLICIT,
    EXT_IPPOOL,
    EXT_LOGTRAFFIC,
    EXT_NAMED,
    EXT_NAT,
    EXT_POLICY_ID,
    EXT_POOLNAME,
    EXT_SERVICE_NEGATE,
    EXT_UNRESOLVED,
    EXT_VIP,
    EXT_VIP_GROUP,
    FAMILY_DUAL,
    FAMILY_IPV4,
    FAMILY_IPV6,
    PORT_PROTOCOLS,
    PROFILE_SETTINGS,
)
from fwaudit.vendors.fortinet_cli import Node

EXT_USERS = "fortinet.users"  # noms cités par « set users » (les autres sont des groupes)
EXT_ANY_SERVICE = "fortinet.any_service"  # nom du service « tout protocole » s'il n'est pas ALL
EXT_INTERNET_SERVICE = "fortinet.internet_service"  # destination : services Internet FortiGuard
_VIP_TYPES = frozenset({"static-nat"})


def _range_value(text: str) -> tuple[AddressKind, str, str | None]:
    """Adresse ``a`` ou plage ``a-b`` d'une IP virtuelle ou d'un pool."""
    start, _, end = text.partition("-")
    if end and end != start:
        return AddressKind.RANGE, start, end
    return AddressKind.HOST, start, None


# --- IP virtuelles et pools ---------------------------------------------------------------------


class NatReader:
    """IP virtuelles, groupes d'IP virtuelles et pools de NAT source d'un VDOM."""

    def __init__(self, ctx: ContextBuilder, containers: list[Node]) -> None:
        """Prépare la lecture d'un VDOM (``containers`` : blocs où chercher les sections)."""
        self.ctx = ctx
        self.containers = containers
        self.rulebase_id = make_id("nat_rulebase", ctx.context_id, "vip")
        self.rules: list[NatRule] = []

    def read(self) -> None:
        """Lit pools, IP virtuelles puis groupes d'IP virtuelles."""
        for node in entries(self.containers, "firewall ippool"):
            self._pool(node)
        for node in entries(self.containers, "firewall vip"):
            try:
                self._vip(node)
            except ValueError:
                self._unsupported(node)
        for node in entries(self.containers, "firewall vipgrp"):
            self._vip_group(node)
        if self.rules:
            self.ctx.nat_rulebases.append(
                NatRulebase(
                    id=self.rulebase_id,
                    name="vip",
                    evaluation=NatEvaluation.BEFORE_POLICY,
                    order=0,
                    rules=tuple(self.rules),
                )
            )

    def _unsupported(self, node: Node) -> None:
        release(node)
        self.ctx.addresses_v4.pop(node.name, None)
        self.ctx.state.issue(
            Severity.WARNING,
            "vip.unsupported",
            f"IP virtuelle « {node.name} » d'un type non pris en charge ou invalide : conservée "
            "telle quelle, non analysée ; les politiques qui la citent la traitent comme un "
            "ensemble opaque.",
        )

    def _pool(self, node: Node) -> None:
        ctx = self.ctx
        start, end = node.value("startip"), node.value("endip")
        try:
            pool = AddressObject(
                id=make_id("address", ctx.scoped("ippool"), node.name),
                name=node.name,
                kind=AddressKind.RANGE,
                value=start,
                value_end=end or start,
                comment=node.value("comments"),
                source_ref=ctx.state.source(node),
                vendor_extensions={EXT_IPPOOL: True},
            )
        except ValueError:
            release(node)
            ctx.pool_names.pop(node.name, None)
            return
        ctx.addresses.append(
            pool.model_copy(update={"vendor_extensions": with_extras(node, {EXT_IPPOOL: True})})
        )

    def _vip(self, node: Node) -> None:
        """Une IP virtuelle : adresses externe et interne, services, règle de traduction.

        Raises:
            ValueError: type non pris en charge ou valeur invalide.
        """
        ctx = self.ctx
        mapped_texts = node.values("mappedip")
        extip = node.value("extip")
        if node.value("type", "static-nat") not in _VIP_TYPES or not extip or not mapped_texts:
            raise ValueError("IP virtuelle non prise en charge")
        external = self._address(node.name, "vip", extip, {EXT_VIP: True})
        internal = self._address(node.name, "vip-mapped", mapped_texts[0], {EXT_IMPLICIT: True})
        original, translated = self._vip_services(node)
        extintf = node.value("extintf", ANY) or ANY
        rule = NatRule(
            id=make_id("nat_rule", self.rulebase_id, node.name),
            name=node.name,
            nat_type=NatType.DESTINATION,
            source_zones=ANY if extintf == ANY else (ctx.zone_ref(extintf),),
            original_destinations=(external.id,),
            original_services=(original.id,) if original else ANY,
            translated_destination_id=internal.id,
            translated_service_id=translated.id if translated else None,
            comment=node.value("comment"),
            source_ref=ctx.state.source(node),
            vendor_extensions={EXT_VIP: True},
        )
        if len(mapped_texts) > 1:
            ctx.state.issue(
                Severity.LOSS,
                "vip.mapped_ranges",
                f"IP virtuelle « {node.name} » : seule la première plage interne est modélisée.",
                rule.id,
            )
        ctx.addresses.extend((external, internal))
        ctx.services.extend(service for service in (original, translated) if service)
        extensions = with_extras(node, {EXT_VIP: True})
        self.rules.append(rule.model_copy(update={"vendor_extensions": extensions}))

    def _address(
        self, name: str, suffix: str, text: str, extensions: dict[str, JsonValue]
    ) -> AddressObject:
        kind, value, value_end = _range_value(text)
        return AddressObject(
            id=make_id("address", self.ctx.scoped(suffix), name),
            name=name,
            kind=kind,
            value=value,
            value_end=value_end,
            vendor_extensions=extensions,
        )

    def _vip_services(self, node: Node) -> tuple[ServiceObject | None, ServiceObject | None]:
        """Services d'origine et traduit d'une redirection de port (``portforward``).

        Raises:
            ValueError: protocole ou ports invalides.
        """
        if node.value("portforward") != ENABLE:
            return None, None
        protocol = PORT_PROTOCOLS.get(node.value("protocol", "tcp") or "tcp")
        if protocol is None:
            raise ValueError("protocole de redirection non pris en charge")
        external = _ports(node.value("extport"))
        internal = _ports(node.value("mappedport")) or external
        services = []
        for suffix, ports in (("vip", external), ("vip-mapped", internal)):
            services.append(
                ServiceObject(
                    id=make_id("service", self.ctx.scoped(suffix), node.name),
                    name=node.name,
                    protocol=protocol,
                    destination_ports=ports,
                    vendor_extensions={EXT_IMPLICIT: True},
                )
            )
        return services[0], services[1]

    def _vip_group(self, node: Node) -> None:
        ctx = self.ctx
        members = tuple(dict.fromkeys(ctx.address_ref(m) for m in node.values("member")))
        ctx.address_groups.append(
            AddressGroup(
                id=make_id("address_group", ctx.scoped("vip"), node.name),
                name=node.name,
                member_ids=members,
                comment=node.value("comments"),
                source_ref=ctx.state.source(node),
                vendor_extensions=with_extras(node, {EXT_VIP_GROUP: True}),
            )
        )


def _ports(text: str | None) -> tuple[PortRange, ...]:
    """Port ``p`` ou plage ``p-q`` d'une IP virtuelle (vide si absent).

    Raises:
        ValueError: valeur invalide.
    """
    if not text:
        return ()
    low, _, high = text.partition("-")
    return (PortRange(start=int(low), end=int(high or low)),)


# --- Politiques ---------------------------------------------------------------------------------


class PolicyReader:
    """Politiques de sécurité d'un VDOM et règles NAT source déduites."""

    def __init__(self, ctx: ContextBuilder, containers: list[Node]) -> None:
        """Prépare la lecture d'un VDOM (``containers`` : blocs où chercher les sections)."""
        self.ctx = ctx
        self.containers = containers
        self.rulebase_id = make_id("rulebase", ctx.context_id, "security")
        self.nat_rulebase_id = make_id("nat_rulebase", ctx.context_id, "policy-nat")
        self.nat_rules: list[NatRule] = []

    def read(self) -> None:
        """Lit les politiques dans l'ordre et construit les bases de règles."""
        rules: list[SecurityRule] = []
        for node in entries(self.containers, "firewall policy"):
            try:
                rules.append(self._rule(node))
            except ValueError:
                release(node)
                self.ctx.state.issue(
                    Severity.BLOCKING,
                    "policy.invalid",
                    f"Politique {node.name} invalide : conservée telle quelle, non analysée ; "
                    "la base de règles analysée est incomplète.",
                )
        self.ctx.rulebases.append(
            Rulebase(id=self.rulebase_id, name="security", rules=tuple(rules))
        )
        if self.nat_rules:
            self.ctx.nat_rulebases.append(
                NatRulebase(
                    id=self.nat_rulebase_id,
                    name="policy-nat",
                    evaluation=NatEvaluation.AFTER_POLICY,
                    order=1,
                    rules=tuple(self.nat_rules),
                )
            )

    def _rule(self, node: Node) -> SecurityRule:
        """Une politique.

        Raises:
            ValueError: valeur invalide.
        """
        ctx = self.ctx
        rule_id = make_id("rule", self.rulebase_id, node.name)
        extensions: dict[str, JsonValue] = {
            EXT_POLICY_ID: node.name,
            EXT_NAMED: node.get("name") is not None,
        }
        sources, family = self._addresses(node, "srcaddr", rule_id)
        destinations, _ = self._destinations(node, rule_id, extensions)
        extensions[EXT_ADDRESS_FAMILY] = family
        rule = SecurityRule(
            id=rule_id,
            name=node.value("name") or node.name,
            enabled=node.value("status") != DISABLE,
            action=self._action(node, rule_id, extensions),
            source_zones=self._zones(node.values("srcintf")),
            destination_zones=self._zones(node.values("dstintf")),
            sources=sources,
            destinations=destinations,
            negate_source=node.value("srcaddr-negate") == ENABLE,
            negate_destination=node.value("dstaddr-negate") == ENABLE,
            services=self._services(node, rule_id, extensions),
            applications=self._refs(node.values("application"), ctx.application_ref),
            users=self._users(node, extensions),
            schedule_id=self._schedule(node.value("schedule")),
            profile_ids=self._profiles(node),
            log=self._log(node, extensions),
            comment=node.value("comments"),
            source_ref=ctx.state.source(node),
        )
        self._policy_nat(node, rule, extensions)
        return rule.model_copy(update={"vendor_extensions": with_extras(node, extensions)})

    # --- Champs --------------------------------------------------------------------------------

    def _zones(self, names: list[str]) -> RefList:
        if not names or ANY in names:
            return ANY
        return tuple(dict.fromkeys(self.ctx.zone_ref(name) for name in names))

    @staticmethod
    def _refs(names: list[str], resolve: Callable[[str], str]) -> RefList:
        return tuple(dict.fromkeys(resolve(name) for name in names)) if names else ANY

    def _addresses(self, node: Node, key: str, rule_id: str) -> tuple[RefList, str]:
        """Adresses IPv4 (``key``) et IPv6 (``key6``) et famille d'adresses de la politique."""
        ipv4, ipv6 = node.values(key), node.values(f"{key}6")
        family = FAMILY_DUAL if ipv4 and ipv6 else FAMILY_IPV6 if ipv6 else FAMILY_IPV4
        if not ipv4 and not ipv6:
            self._incomplete(node, rule_id, key)
            return ANY, family
        if self._universal(ipv4, ipv6=False) and self._universal(ipv6, ipv6=True):
            return ANY, family  # « all » prédéfini : toute la famille d'adresses
        refs = [self.ctx.address_ref(n) for n in ipv4] + [
            self.ctx.address_ref(n, ipv6=True) for n in ipv6
        ]
        return tuple(dict.fromkeys(refs)), family

    def _universal(self, names: list[str], ipv6: bool) -> bool:
        """Vrai si la liste est vide ou se réduit à l'adresse ``all`` de toute la famille."""
        return not names or (names == [ALL] and self.ctx.covers_all(ALL, ipv6))

    def _destinations(
        self, node: Node, rule_id: str, extensions: dict[str, JsonValue]
    ) -> tuple[RefList, str]:
        """Destinations : adresses, ou services Internet FortiGuard (ensemble opaque)."""
        if node.value("internet-service") != ENABLE:
            return self._addresses(node, "dstaddr", rule_id)
        names = node.values("internet-service-name") or node.values("internet-service-id")
        label = "internet-service:" + ",".join(names)
        group_id = make_id("address_group", self.ctx.scoped("internet-service"), node.name)
        self.ctx.address_groups.append(
            AddressGroup(
                id=group_id,
                name=label,
                dynamic_filter=label,
                vendor_extensions={EXT_INTERNET_SERVICE: True, EXT_IMPLICIT: True},
            )
        )
        node.used.difference_update({"internet-service-name", "internet-service-id"})
        node.used.discard("internet-service")  # réglages conservés, réécrits tels quels
        extensions[EXT_INTERNET_SERVICE] = True
        self.ctx.state.issue(
            Severity.WARNING,
            "policy.internet_service",
            f"Politique {node.name} : destination exprimée en services Internet FortiGuard, "
            "traitée comme un ensemble opaque.",
            rule_id,
        )
        return (group_id,), FAMILY_IPV4

    def _incomplete(self, node: Node, rule_id: str, key: str) -> None:
        self.ctx.state.issue(
            Severity.BLOCKING,
            "policy.incomplete",
            f"Politique {node.name} sans « {key} » : traitée comme « any », ce qui peut être "
            "plus large que l'original.",
            rule_id,
        )

    def _action(self, node: Node, rule_id: str, extensions: dict[str, JsonValue]) -> Action:
        raw = node.value("action", "deny") or "deny"
        if raw not in ACTIONS:
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.action",
                f"Politique {node.name} : action « {raw} » inconnue, traitée comme un refus.",
                rule_id,
            )
            extensions[EXT_ACTION] = raw
            return Action.DENY
        if raw == "ipsec":
            extensions[EXT_ACTION] = raw
        return ACTIONS[raw]

    def _services(self, node: Node, rule_id: str, extensions: dict[str, JsonValue]) -> RefList:
        names = node.values("service")
        if node.value("service-negate") == ENABLE:
            extensions[EXT_SERVICE_NEGATE] = True
            self.ctx.state.issue(
                Severity.BLOCKING,
                "policy.service_negate",
                f"Politique {node.name} : la négation des services n'est pas modélisée ; la règle "
                "est analysée sans négation.",
                rule_id,
            )
        any_names = [name for name in names if self.ctx.is_any_service(name)]
        if any_names:
            if any_names[0] != ALL_SERVICE:
                extensions[EXT_ANY_SERVICE] = any_names[0]
            return ANY
        if not names:
            self._incomplete(node, rule_id, "service")
        return self._refs(names, self.ctx.service_ref)

    def _users(self, node: Node, extensions: dict[str, JsonValue]) -> RefList:
        users, groups = node.values("users"), node.values("groups")
        if users:
            extensions[EXT_USERS] = list(users)
        return self._refs([*groups, *users], self.ctx.user_ref)

    def _schedule(self, name: str | None) -> str | None:
        ctx = self.ctx
        if name is None or ctx.is_always(name):
            return None
        if name not in ctx.schedule_names:
            schedule = Schedule(
                id=make_id("schedule", ctx.scoped("unresolved"), name),
                name=name,
                vendor_extensions={EXT_UNRESOLVED: True},
            )
            ctx.schedules.append(schedule)
            ctx.schedule_names[name] = schedule.id
            ctx.state.issue(
                Severity.WARNING,
                "schedule.unresolved",
                f"Plage horaire « {name} » citée mais non analysée (groupe de plages ou absente).",
                schedule.id,
            )
        return ctx.schedule_names[name]

    def _profiles(self, node: Node) -> tuple[str, ...]:
        """Profils appliqués : seulement si l'inspection (``utm-status``) est activée.

        Sinon, les profils cités restent conservés tels quels dans les réglages de la règle.
        """
        if node.value("utm-status") != ENABLE:
            return ()
        refs: list[str] = []
        for setting in PROFILE_SETTINGS:
            name = node.value(setting)
            if name:
                refs.append(self.ctx.profile_ref(setting, name))
        return tuple(refs)

    @staticmethod
    def _log(node: Node, extensions: dict[str, JsonValue]) -> LogSetting:
        raw = node.value("logtraffic")
        if raw is not None:
            extensions[EXT_LOGTRAFFIC] = raw
        return LogSetting(
            at_start=node.value("logtraffic-start") == ENABLE, at_end=(raw or "utm") == "all"
        )

    def _policy_nat(self, node: Node, rule: SecurityRule, extensions: dict[str, JsonValue]) -> None:
        """Règle NAT source déduite d'une politique ``set nat enable``."""
        if node.value("nat") != ENABLE:
            return
        extensions[EXT_NAT] = True
        pools = node.values("poolname") if node.value("ippool") == ENABLE else []
        if pools:
            extensions[EXT_POOLNAME] = list(pools)
        translated = self.ctx.pool_names.get(pools[0]) if pools else None
        if len(pools) > 1 or (pools and translated is None):
            self.ctx.state.issue(
                Severity.LOSS,
                "nat.pool",
                f"Politique {node.name} : seul un pool de NAT source connu est modélisé.",
                rule.id,
            )
        self.nat_rules.append(
            NatRule(
                id=make_id("nat_rule", self.nat_rulebase_id, node.name),
                name=rule.name,
                enabled=rule.enabled,
                nat_type=NatType.SOURCE,
                source_zones=rule.source_zones,
                destination_zones=rule.destination_zones,
                original_sources=rule.sources,
                original_destinations=rule.destinations,
                original_services=rule.services,
                translated_source_id=translated,
                vendor_extensions={EXT_DERIVED: True, EXT_POLICY_ID: node.name},
            )
        )
