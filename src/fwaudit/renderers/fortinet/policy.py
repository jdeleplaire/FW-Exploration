"""Rendu FortiOS de la politique : politiques de sécurité et IP virtuelles (ADR-0016)."""

from __future__ import annotations

from pydantic import JsonValue

from fwaudit.model.base import Vendor
from fwaudit.model.objects import AddressObject, RefList, ServiceObject
from fwaudit.model.policy import Action, AddressSpace, Context, NatRule, SecurityRule
from fwaudit.model.report import Severity
from fwaudit.renderers.base import foreign_policy_issues, layered_policy_issues
from fwaudit.renderers.fortinet.state import Names, RenderState
from fwaudit.vendors.fortinet import (
    ACTIONS,
    ALL,
    ALL_SERVICE,
    ALWAYS,
    ANY,
    CANONICAL_ACTIONS,
    ENABLE,
    EXT_ACTION,
    EXT_ADDRESS_FAMILY,
    EXT_DERIVED,
    EXT_LOGTRAFFIC,
    EXT_NAMED,
    EXT_NAT,
    EXT_POLICY_ID,
    EXT_POOLNAME,
    EXT_SERVICE_NEGATE,
    EXT_SETTINGS,
    EXT_VIP,
    FAMILY_DUAL,
    FAMILY_IPV4,
    FAMILY_IPV6,
    PROFILE_SETTINGS,
    PROTOCOL_NAMES,
)
from fwaudit.vendors.fortinet_cli import Node, new_config, new_entry, put, restore

EXT_USERS = "fortinet.users"
EXT_ANY_SERVICE = "fortinet.any_service"
EXT_INTERNET_SERVICE = "fortinet.internet_service"


def _zones(refs: RefList, names: Names) -> list[str]:
    return [ANY] if refs == ANY else names.names(refs)


def _addresses(node: Node, key: str, refs: RefList, names: Names, family: str) -> None:
    """``key`` (IPv4) et ``key6`` (IPv6), répartis d'après la famille de chaque objet cité."""
    if refs == ANY:
        ipv4 = [ALL] if family in (FAMILY_IPV4, FAMILY_DUAL) else []
        ipv6 = [ALL] if family in (FAMILY_IPV6, FAMILY_DUAL) else []
    else:
        ipv4 = [names.name(r) for r in refs if not names.is_ipv6(r)]
        ipv6 = [names.name(r) for r in refs if names.is_ipv6(r)]
    put(node, key, ipv4, quoted=True)
    put(node, f"{key}6", ipv6, quoted=True)


class PolicyWriter:
    """Écriture des politiques d'un contexte."""

    def __init__(self, parent: Node, names: Names, state: RenderState) -> None:
        """Prépare l'écriture sous ``parent`` (bloc racine ou entrée de VDOM)."""
        self.parent = parent
        self.names = names
        self.state = state

    def write(self, context: Context) -> None:
        """Toutes les bases de règles, à la suite et dans l'ordre d'évaluation."""
        self.state.issues.extend(layered_policy_issues(context))
        self.state.issues.extend(
            foreign_policy_issues(context, AddressSpace.PRE_NAT, Vendor.FORTINET)
        )
        rulebases = sorted(context.rulebases, key=lambda rb: (rb.stage.value != "pre", rb.order))
        if len(rulebases) > 1:
            self.state.issue(
                Severity.WARNING,
                "policy.rulebases",
                f"VDOM « {context.name} » : {len(rulebases)} bases de règles mises bout à bout "
                "dans une seule liste de politiques FortiOS.",
            )
        new_config(self.parent, "firewall policy")  # toujours écrite : repère d'ordre
        number = 0
        for rulebase in rulebases:
            for rule in rulebase.rules:
                number += 1
                self._rule(rule, number)
        self._report_nat(context)

    def _rule(self, rule: SecurityRule, number: int) -> None:
        ext = rule.vendor_extensions
        policy_id = ext.get(EXT_POLICY_ID)
        node = new_entry(new_config(self.parent, "firewall policy"), str(policy_id or number))
        if ext.get(EXT_NAMED, True):
            put(node, "name", [rule.name], quoted=True)
        if not rule.enabled:
            put(node, "status", ["disable"])
        put(node, "srcintf", _zones(rule.source_zones, self.names), quoted=True)
        put(node, "dstintf", _zones(rule.destination_zones, self.names), quoted=True)
        put(node, "action", [self._action(rule)])
        family = str(ext.get(EXT_ADDRESS_FAMILY, FAMILY_DUAL))
        _addresses(node, "srcaddr", rule.sources, self.names, family)
        if not ext.get(EXT_INTERNET_SERVICE):
            _addresses(node, "dstaddr", rule.destinations, self.names, family)
        if rule.negate_source:
            put(node, "srcaddr-negate", [ENABLE])
        if rule.negate_destination:
            put(node, "dstaddr-negate", [ENABLE])
        put(node, "schedule", [self._schedule(rule)], quoted=True)
        put(node, "service", self._services(rule), quoted=True)
        if ext.get(EXT_SERVICE_NEGATE):
            put(node, "service-negate", [ENABLE])
        self._identities(node, rule)
        self._profiles(node, rule)
        self._log(node, rule)
        put(node, "comments", [rule.comment] if rule.comment else [], quoted=True)
        self._nat(node, ext)
        restore(node, ext.get(EXT_SETTINGS))

    def _action(self, rule: SecurityRule) -> str:
        raw = rule.vendor_extensions.get(EXT_ACTION)
        if isinstance(raw, str) and ACTIONS.get(raw, Action.DENY) == rule.action:
            return raw  # action d'origine (ipsec, ou inconnue lue comme un refus)
        if rule.action == Action.REJECT:
            self.state.issue(
                Severity.LOSS,
                "policy.reject",
                f"Règle « {rule.name} » : le rejet actif devient un refus FortiOS (deny).",
                rule.id,
            )
        return CANONICAL_ACTIONS[rule.action]

    def _schedule(self, rule: SecurityRule) -> str:
        return self.names.name(rule.schedule_id) if rule.schedule_id else ALWAYS

    def _services(self, rule: SecurityRule) -> list[str]:
        if rule.services == ANY:
            name = rule.vendor_extensions.get(EXT_ANY_SERVICE)
            return [name if isinstance(name, str) else ALL_SERVICE]
        return self.names.names(rule.services)

    def _identities(self, node: Node, rule: SecurityRule) -> None:
        users_ext = rule.vendor_extensions.get(EXT_USERS)
        users = set(users_ext) if isinstance(users_ext, list) else set()
        identities = self.names.names(rule.users)
        put(node, "groups", [n for n in identities if n not in users], quoted=True)
        put(node, "users", [n for n in identities if n in users], quoted=True)
        apps = [] if rule.applications == ANY else rule.applications
        put(node, "application", [self._app_id(a) for a in apps])

    def _app_id(self, element_id: str) -> str:
        element = self.names.elements.get(element_id)
        return str(getattr(element, "vendor_app_id", self.names.name(element_id)))

    def _profiles(self, node: Node, rule: SecurityRule) -> None:
        if rule.profile_ids:
            put(node, "utm-status", [ENABLE])
        for profile_id in rule.profile_ids:
            profile = self.names.elements.get(profile_id)
            profile_type = getattr(profile, "profile_type", "")
            if profile is not None and profile_type in PROFILE_SETTINGS:
                put(node, profile_type, [profile.name], quoted=True)
            else:
                self.state.issue(
                    Severity.LOSS,
                    "policy.profile",
                    f"Règle « {rule.name} » : profil « {self.names.name(profile_id)} » sans "
                    "équivalent FortiOS, non écrit.",
                    rule.id,
                )

    @staticmethod
    def _log(node: Node, rule: SecurityRule) -> None:
        raw = rule.vendor_extensions.get(EXT_LOGTRAFFIC)
        if isinstance(raw, str):
            put(node, "logtraffic", [raw])
        elif rule.log.at_end:
            put(node, "logtraffic", ["all"])
        if rule.log.at_start:
            put(node, "logtraffic-start", [ENABLE])

    @staticmethod
    def _nat(node: Node, ext: dict[str, JsonValue]) -> None:
        if not ext.get(EXT_NAT):
            return
        put(node, "nat", [ENABLE])
        pools = ext.get(EXT_POOLNAME)
        if isinstance(pools, list) and pools:
            put(node, "ippool", [ENABLE])
            put(node, "poolname", [str(pool) for pool in pools], quoted=True)

    def _report_nat(self, context: Context) -> None:
        for rulebase in context.nat_rulebases:
            for rule in rulebase.rules:
                ext = rule.vendor_extensions
                if not ext.get(EXT_DERIVED) and not ext.get(EXT_VIP):
                    self.state.issue(
                        Severity.LOSS,
                        "nat.unconverted",
                        f"Règle NAT « {rule.name} » sans équivalent direct FortiOS (IP virtuelle "
                        "ou NAT de politique) : non écrite.",
                        rule.id,
                    )


# --- IP virtuelles ------------------------------------------------------------------------------


def _address_text(element: object) -> str | None:
    if not isinstance(element, AddressObject) or element.value is None:
        return None
    if element.value_end:
        return f"{element.value}-{element.value_end}"
    return element.value


def _port_text(element: object) -> str | None:
    if not isinstance(element, ServiceObject) or not element.destination_ports:
        return None
    ports = element.destination_ports[0]
    return str(ports.start) if ports.start == ports.end else f"{ports.start}-{ports.end}"


def render_vips(parent: Node, context: Context, names: Names) -> None:
    """Section ``firewall vip`` (règles NAT issues d'une IP virtuelle)."""
    for rulebase in context.nat_rulebases:
        for rule in rulebase.rules:
            if rule.vendor_extensions.get(EXT_VIP):
                _vip(parent, rule, names)


def _vip(parent: Node, rule: NatRule, names: Names) -> None:
    node = new_entry(new_config(parent, "firewall vip"), rule.name)
    external = (
        names.elements.get(rule.original_destinations[0])
        if rule.original_destinations != ANY
        else None
    )
    internal = names.elements.get(rule.translated_destination_id or "")
    put(node, "extip", [_address_text(external) or ""])
    put(node, "mappedip", [_address_text(internal) or ""], quoted=True)
    if rule.source_zones != ANY:
        put(node, "extintf", names.names(rule.source_zones), quoted=True)
    original = (
        names.elements.get(rule.original_services[0]) if rule.original_services != ANY else None
    )
    if isinstance(original, ServiceObject):
        translated = names.elements.get(rule.translated_service_id or "")
        put(node, "portforward", [ENABLE])
        if original.protocol != PROTOCOL_NAMES_REVERSE["tcp"]:
            put(node, "protocol", [PROTOCOL_NAMES.get(original.protocol, "tcp")])
        put(node, "extport", [_port_text(original) or ""])
        mapped = _port_text(translated)
        if mapped:
            put(node, "mappedport", [mapped])
    put(node, "comment", [rule.comment] if rule.comment else [], quoted=True)
    restore(node, rule.vendor_extensions.get(EXT_SETTINGS))


PROTOCOL_NAMES_REVERSE = {name: number for number, name in PROTOCOL_NAMES.items()}
