"""Rendu PAN-OS de la politique : règles de sécurité et règles NAT."""

from __future__ import annotations

from fwaudit.core import xml
from fwaudit.core.xml import Element
from fwaudit.model.policy import NatRule, NatType, RuleType, SecurityRule
from fwaudit.renderers.paloalto.tree import Names, entry, members, path, text
from fwaudit.vendors.paloalto import (
    ANY,
    APPLICATION_DEFAULT,
    CANONICAL_ACTIONS,
    EXT_ACTION,
    EXT_BIDIRECTIONAL,
    EXT_LOG_END_DEFAULT,
    EXT_NAT_SOURCE,
    EXT_SERVICE,
    YES,
)

#: Forme PAN-OS de traduction source par défaut, pour un NIR sans extension PAN-OS.
NAT_SOURCE_FORMS = {
    NatType.SOURCE: "dynamic-ip-and-port",
    NatType.DYNAMIC: "dynamic-ip",
    NatType.STATIC: "static-ip",
    NatType.BIDIRECTIONAL: "static-ip",
}


def _flag(parent: Element, tag: str, value: bool) -> None:
    """Ajoute ``<tag>yes</tag>`` si ``value`` est vrai (« no » est la valeur par défaut)."""
    if value:
        xml.sub_element(parent, tag, YES)


def _profiles(
    node: Element, rule: SecurityRule, names: Names, profile_types: dict[str, str]
) -> None:
    """Profils de sécurité : groupe(s) de profils ou profils individuels par type."""
    if not rule.profile_ids:
        return
    setting = xml.sub_element(node, "profile-setting")
    groups = [names.of(p) for p in rule.profile_ids if profile_types.get(p) == "group"]
    if groups:
        members(setting, "group", groups)
    individual = [p for p in rule.profile_ids if profile_types.get(p, "group") != "group"]
    for profile_id in individual:
        container = path(setting, "profiles", profile_types[profile_id])
        xml.sub_element(container, "member", names.of(profile_id))


def render_security_rule(
    rules: Element, rule: SecurityRule, names: Names, profile_types: dict[str, str]
) -> None:
    """Écrit une règle de sécurité."""
    ext = rule.vendor_extensions
    node = entry(rules, rule, description=False)
    members(node, "from", names.refs(rule.source_zones))
    members(node, "to", names.refs(rule.destination_zones))
    members(node, "source", names.refs(rule.sources))
    members(node, "destination", names.refs(rule.destinations))
    members(node, "source-user", names.refs(rule.users))
    members(node, "application", names.refs(rule.applications))
    service = [APPLICATION_DEFAULT] if ext.get(EXT_SERVICE) == APPLICATION_DEFAULT else None
    members(node, "service", service or names.refs(rule.services))
    text(node, "action", str(ext.get(EXT_ACTION, CANONICAL_ACTIONS[rule.action])))
    _flag(node, "disabled", not rule.enabled)
    _flag(node, "negate-source", rule.negate_source)
    _flag(node, "negate-destination", rule.negate_destination)
    _flag(node, "log-start", rule.log.at_start)
    if not (ext.get(EXT_LOG_END_DEFAULT) and rule.log.at_end):
        text(node, "log-end", YES if rule.log.at_end else "no")
    if rule.schedule_id is not None:
        text(node, "schedule", names.of(rule.schedule_id))
    _profiles(node, rule, names, profile_types)
    if rule.url_categories != ANY:
        members(node, "category", names.refs(rule.url_categories))
    if rule.source_hip:
        members(node, "source-hip", rule.source_hip)
    if rule.destination_hip:
        members(node, "destination-hip", rule.destination_hip)
    if rule.rule_type is not RuleType.UNIVERSAL:
        text(node, "rule-type", rule.rule_type.value)
    if rule.log_profile_id is not None:
        text(node, "log-setting", names.of(rule.log_profile_id))
    text(node, "description", rule.comment)


def render_default_rule(
    rules: Element, rule: SecurityRule, names: Names, profile_types: dict[str, str]
) -> None:
    """Écrit la redéfinition d'une règle par défaut."""
    node = entry(rules, rule)
    text(node, "action", str(rule.vendor_extensions.get(EXT_ACTION, rule.action.value)))
    _flag(node, "log-start", rule.log.at_start)
    _flag(node, "log-end", rule.log.at_end)
    if rule.log_profile_id is not None:
        text(node, "log-setting", names.of(rule.log_profile_id))
    _profiles(node, rule, names, profile_types)


def _source_translation(node: Element, rule: NatRule, names: Names) -> None:
    """Traduction source représentée dans le NIR."""
    if rule.translated_source_id is None:
        return
    form = str(rule.vendor_extensions.get(EXT_NAT_SOURCE, NAT_SOURCE_FORMS[rule.nat_type]))
    translation = xml.sub_element(xml.sub_element(node, "source-translation"), form)
    address = names.of(rule.translated_source_id)
    if form == "static-ip":
        text(translation, "translated-address", address)
        bidirectional = rule.vendor_extensions.get(EXT_BIDIRECTIONAL)
        _flag(
            translation,
            "bi-directional",
            bool(bidirectional) or rule.nat_type == NatType.BIDIRECTIONAL,
        )
    else:
        members(translation, "translated-address", [address])


def render_nat_rule(rules: Element, rule: NatRule, names: Names) -> None:
    """Écrit une règle NAT."""
    node = entry(rules, rule, description=False)
    members(node, "from", names.refs(rule.source_zones))
    members(node, "to", names.refs(rule.destination_zones))
    members(node, "source", names.refs(rule.original_sources))
    members(node, "destination", names.refs(rule.original_destinations))
    services = names.refs(rule.original_services)
    text(node, "service", services[0] if len(services) == 1 else ANY)
    _source_translation(node, rule, names)
    if rule.translated_destination_id is not None:
        translation = xml.sub_element(node, "destination-translation")
        text(translation, "translated-address", names.of(rule.translated_destination_id))
    _flag(node, "disabled", not rule.enabled)
    text(node, "description", rule.comment)
