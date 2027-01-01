"""Tests du parseur PAN-OS sur les fixtures synthétiques."""

from collections.abc import Iterable
from datetime import UTC, datetime

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import NirElement, OriginLevel
from fwaudit.model.document import to_json
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressKind
from fwaudit.model.policy import Action, NatType, RuleType
from fwaudit.model.report import Severity
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto import PanosParser
from fwaudit.parsers.paloalto import parser as module
from fwaudit.parsers.paloalto.builder import address_value
from fwaudit.vendors import paloalto as pan

from .conftest import context, fixture_bytes, parse_bytes


def by_name[T: NirElement](elements: Iterable[T], name: str) -> T:
    return next(e for e in elements if e.name == name)


def features(result: ParseResult) -> list[str]:
    return [issue.feature for issue in result.report.issues]


# --- Détection et refus ---------------------------------------------------------------------


def test_detects_running_config() -> None:
    parser = PanosParser()
    assert parser.detect(fixture_bytes("multi_vsys.xml"))
    assert parser.detect(fixture_bytes("single_vsys.xml"))
    assert not parser.detect(b"config firewall policy\nend\n")
    assert not parser.detect(fixture_bytes("snippets/not_panos.xml"))


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"<other/>", "racine <config>"),
        (fixture_bytes("snippets/no_device.xml"), "sans équipement"),
        (b"<config", "mal formé"),
    ],
)
def test_invalid_documents_are_refused(payload: bytes, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        parse_bytes(payload)


# --- Document -------------------------------------------------------------------------------


def test_document_metadata_and_device(multi: ParseResult) -> None:
    document = multi.document
    assert document.meta.parser == pan.PARSER_NAME
    assert document.meta.detected_vendor.value == "paloalto"
    device = document.devices[0]
    assert device.name == "fw-lab-01"
    assert device.os_version == "11.1.0"
    assert device.vendor_extensions[pan.EXT_DEVICE_ENTRY] == "localhost.localdomain"
    assert [c.name for c in device.contexts] == ["vsys1", "vsys2"]


def test_contexts_are_self_consistent(multi: ParseResult, single: ParseResult) -> None:
    for result in (multi, single):
        for ctx in result.document.devices[0].contexts:
            assert ContextIndex(ctx).problems() == []


def test_parsing_is_deterministic() -> None:
    first = parse_bytes(fixture_bytes("multi_vsys.xml"))
    second = parse_bytes(fixture_bytes("multi_vsys.xml"))
    assert to_json(first.document) == to_json(second.document)


# --- Secrets --------------------------------------------------------------------------------


def test_no_secret_reaches_the_nir(multi: ParseResult) -> None:
    text = to_json(multi.document)
    for secret in (
        "NotARealHashValue",
        "AnotherFakeHash",
        "synthetic-community",
        "SyntheticEncrypted",
    ):
        assert secret not in text
    assert text.count("FWAUDIT-SECRET-REF:") >= 1  # la PSK IKE, dans un bloc conservé
    admin = context(multi, "vsys1").admin_access
    assert admin is not None
    accounts = {a.name: a for a in admin.local_accounts}
    assert accounts["admin"].role == "superuser"
    assert accounts["admin"].password is not None
    assert accounts["admin"].password.secret_type == "password_hash"  # noqa: S105 - type, pas valeur
    assert accounts["auditor"].role == "deviceadmin"
    assert admin.snmp_versions == ("v2c",)
    assert admin.snmp_communities[0].secret_type == "snmp_community"  # noqa: S105 - type
    assert "secrets.masked" in features(multi)


def test_fingerprint_depends_on_key() -> None:
    data = fixture_bytes("multi_vsys.xml")
    other = PanosParser().parse(ParseRequest(data, "f.xml", datetime.now(UTC), bytes(32)))
    mine = parse_bytes(data)
    first = context(mine, "vsys1").admin_access
    second = context(other, "vsys1").admin_access
    assert first is not None and second is not None
    assert first.local_accounts[0].password != second.local_accounts[0].password


# --- Objets ---------------------------------------------------------------------------------


def test_shared_objects_are_copied_and_shadowed(multi: ParseResult) -> None:
    vsys1, vsys2 = context(multi, "vsys1"), context(multi, "vsys2")
    shared_dns = by_name(vsys1.addresses, "dns-public")
    assert shared_dns.vendor_extensions[pan.EXT_SCOPE] == "shared"
    assert shared_dns.comment == "Résolveur DNS (synthétique)"
    local = [a for a in vsys2.addresses if a.name == "dns-public"]
    assert len(local) == 2  # copie partagée + objet local qui la masque
    rule = vsys2.rulebases[0].rules[0]
    assert rule.destinations != "any"
    target = by_name([a for a in local if pan.EXT_SCOPE not in a.vendor_extensions], "dns-public")
    assert rule.destinations == (target.id,)


def test_address_kinds(multi: ParseResult) -> None:
    vsys1 = context(multi, "vsys1")
    kinds = {a.name: (a.kind, a.value, a.value_end) for a in vsys1.addresses}
    assert kinds["srv-web"] == (AddressKind.HOST, "192.0.2.10", None)
    assert kinds["plage-clients"] == (AddressKind.RANGE, "192.0.2.100", "192.0.2.150")
    assert kinds["site-mise-a-jour"] == (AddressKind.FQDN, "updates.example.com", None)
    assert kinds["impairs"][0] == AddressKind.WILDCARD
    loose = by_name(vsys1.addresses, "lan-mal-ecrit")
    assert (loose.kind, loose.value) == (AddressKind.NETWORK, "192.0.2.0/24")
    assert loose.vendor_extensions[pan.EXT_VALUE] == "192.0.2.77/24"
    assert by_name(vsys1.addresses, "net-doc-3").tags == ("externe",)
    assert "adresse-invalide" not in kinds
    assert "address.invalid" in features(multi)


def test_groups_and_services(multi: ParseResult) -> None:
    vsys1 = context(multi, "vsys1")
    groups = {g.name: g for g in vsys1.address_groups}
    assert len(groups["grp-web"].member_ids) == 3
    assert groups["grp-dynamique"].dynamic_filter == "'quarantaine' and 'lab'"
    service = by_name(vsys1.services, "tcp-8443")
    assert service.protocol == 6
    assert [(r.start, r.end) for r in service.destination_ports] == [(8443, 8443), (9000, 9010)]
    assert [(r.start, r.end) for r in service.source_ports] == [(1024, 65535)]
    assert by_name(vsys1.services, "sctp-3868").protocol == 132
    predefined = by_name(vsys1.services, "service-https")
    assert predefined.vendor_extensions[pan.EXT_PREDEFINED] is True
    group = by_name(vsys1.service_groups, "sg-web")
    assert predefined.id in group.member_ids
    schedule = by_name(vsys1.schedules, "heures-ouvrees")
    assert schedule.recurrence is not None and schedule.recurrence.startswith("<schedule-type>")


def test_invalid_objects_are_reported(single: ParseResult) -> None:
    vsys1 = context(single, "vsys1")
    assert {s.name for s in vsys1.services} >= {"udp-161"}
    assert "deux-protocoles" not in {s.name for s in vsys1.services}
    assert features(single).count("service.invalid") == 2
    unresolved = by_name(vsys1.service_groups, "service-inexistant")
    assert unresolved.vendor_extensions[pan.EXT_UNRESOLVED] is True
    assert single.report.incomplete


# --- Réseau ---------------------------------------------------------------------------------


def test_interfaces_are_assigned_to_vsys(multi: ParseResult) -> None:
    vsys1, vsys2 = context(multi, "vsys1"), context(multi, "vsys2")
    names1 = {i.name for i in vsys1.interfaces}
    assert names1 == {"ethernet1/1", "ethernet1/2", "ethernet1/2.10", "ethernet1/4", "loopback.1"}
    assert {i.name for i in vsys2.interfaces} == {"ethernet1/3"}
    unit = by_name(vsys1.interfaces, "ethernet1/2.10")
    assert unit.vendor_extensions[pan.EXT_PARENT] == "ethernet1/2"
    assert unit.vendor_extensions[pan.EXT_UNIT_TAG] == "10"
    assert unit.zone_id == by_name(vsys1.zones, "trust").id
    dual = by_name(vsys1.interfaces, "ethernet1/2")
    assert dual.addresses == ("192.0.2.1/24", "2001:db8:10::1/64")
    assert by_name(vsys1.interfaces, "ethernet1/1").comment == "Lien externe"
    assert (
        by_name(vsys1.interfaces, "ethernet1/4").vendor_extensions[pan.EXT_MODE] == "virtual-wire"
    )


def test_admin_services_come_from_management_profiles(multi: ParseResult) -> None:
    admin = context(multi, "vsys1").admin_access
    assert admin is not None
    services = {s.interface_id: s.protocols for s in admin.services}
    unit = by_name(context(multi, "vsys1").interfaces, "ethernet1/2.10")
    assert services[unit.id] == ("https", "ssh", "ping")
    assert admin.banner == "Accès réservé aux personnes autorisées."
    assert admin.ntp_servers == ("192.0.2.123", "198.51.100.123")
    assert admin.session_timeout_minutes == 10


def test_routes(multi: ParseResult, single: ParseResult) -> None:
    vsys1, vsys2 = context(multi, "vsys1"), context(multi, "vsys2")
    routes1 = {r.name: r for r in vsys1.routes}
    assert routes1["defaut"].gateway == "203.0.113.254"
    assert routes1["defaut"].metric == 10
    assert routes1["defaut-v6"].vendor_extensions[pan.EXT_FAMILY] == "ipv6"
    assert routes1["trou-noir"].gateway is None
    assert {r.name for r in vsys2.routes} == {"vers-lab"}
    single_routes = context(single, "vsys1").routes
    assert [r.name for r in single_routes] == ["lab"]
    assert "route.unparsed" in features(single)


def test_zone_edge_cases(single: ParseResult) -> None:
    vsys1 = context(single, "vsys1")
    zones = {z.name: z for z in vsys1.zones}
    assert zones["vpn"].vendor_extensions[pan.EXT_ZONE_TYPE] == "tunnel"
    assert zones["vpn"].interface_ids == ()
    assert pan.EXT_ZONE_TYPE not in zones["sans-reseau"].vendor_extensions
    phantom = by_name(vsys1.interfaces, "ethernet1/9")
    assert phantom.vendor_extensions[pan.EXT_IMPLICIT] is True
    assert zones["dmz-absente"].vendor_extensions[pan.EXT_UNRESOLVED] is True


# --- Politique ------------------------------------------------------------------------------


def test_security_rules(multi: ParseResult) -> None:
    vsys1 = context(multi, "vsys1")
    rulebase = vsys1.rulebases[0]
    assert rulebase.implicit_action == Action.DENY
    rules = {r.name: r for r in rulebase.rules}
    assert [r.name for r in rulebase.rules] == [
        "web-entrant",
        "admin-interne",
        "dns-sortant",
        "rejet-final",
    ]
    web = rules["web-entrant"]
    assert web.services == "any"
    assert web.vendor_extensions[pan.EXT_SERVICE] == "application-default"
    assert web.vendor_extensions[pan.EXT_ATTRIBUTES] == {
        "uuid": "00000000-0000-4000-8000-000000000001"
    }
    assert web.log.at_end and not web.log.at_start
    assert web.comment == "Publication web"
    dns = rules["dns-sortant"]
    assert dns.action == Action.DENY and dns.vendor_extensions[pan.EXT_ACTION] == "drop"
    assert not dns.enabled and dns.negate_destination and dns.log.at_start
    assert dns.vendor_extensions[pan.EXT_LOG_END_DEFAULT] is True
    assert rules["rejet-final"].action == Action.REJECT
    admin = rules["admin-interne"]
    assert admin.schedule_id is not None and len(admin.profile_ids) == 2
    assert admin.users != "any"


def test_literal_and_unresolved_addresses(multi: ParseResult) -> None:
    vsys1 = context(multi, "vsys1")
    literal = by_name(vsys1.addresses, "198.51.100.0/25")
    assert literal.vendor_extensions[pan.EXT_LITERAL] is True
    assert by_name(vsys1.addresses, "192.0.2.20-192.0.2.30").kind == AddressKind.RANGE
    unresolved = by_name(vsys1.address_groups, "liste-externe-menaces")
    assert unresolved.dynamic_filter == "unresolved:liste-externe-menaces"
    assert "address.unresolved" in features(multi)


def test_partial_semantics_are_reported(multi: ParseResult, single: ParseResult) -> None:
    assert "rule.application-default" in features(multi)
    rules = {r.name: r for r in context(multi, "vsys1").rulebases[0].rules}
    assert rules["admin-interne"].rule_type is RuleType.INTRAZONE
    assert rules["web-entrant"].application_default and rules["web-entrant"].unmodeled == ()
    snmp = context(single, "vsys1").rulebases[0].rules[0]
    categories = {c.id: c for c in context(single, "vsys1").url_categories}
    assert [categories[i].name for i in snmp.url_categories] == ["business-systems"]
    assert snmp.unmodeled == ("schedule",)  # plage inconnue : trafic couvert indéterminé
    assert "rule.unmodeled" in features(single)
    assert "rulebase.intrazone-default" in features(multi)
    blocking = [i for i in single.report.issues if i.severity == Severity.BLOCKING]
    assert {i.feature for i in blocking} == {"service.unresolved", "rule.action", "rule.incomplete"}
    assert features(single).count("rule.incomplete") == 2  # une règle de sécurité, une NAT
    assert "rule.schedule" in features(single)


def test_rule_with_unknown_action_keeps_its_position(single: ParseResult) -> None:
    vsys1 = context(single, "vsys1")
    assert [r.name for r in vsys1.rulebases[0].rules] == ["snmp-supervision", "zone-fantome"]
    block = next(b for b in vsys1.unparsed if "action-inconnue" in b.text)
    assert block.vendor_extensions[pan.EXT_POSITION] == 1
    incomplete = next(b for b in vsys1.unparsed if "regle-incomplete" in b.text)
    assert incomplete.vendor_extensions[pan.EXT_POSITION] == 2
    rule = vsys1.rulebases[0].rules[0]
    assert rule.action == Action.REJECT and rule.negate_source and not rule.log.at_end
    assert rule.schedule_id is None


def test_nat_rules(multi: ParseResult, single: ParseResult) -> None:
    nat = {r.name: r for r in context(multi, "vsys1").nat_rulebases[0].rules}
    assert nat["snat-sortant"].nat_type == NatType.SOURCE
    assert nat["snat-sortant"].translated_source_id is None
    assert nat["dnat-web"].nat_type == NatType.DESTINATION
    assert nat["dnat-web"].translated_destination_id is not None
    assert nat["static-bidir"].nat_type == NatType.BIDIRECTIONAL
    assert nat["pool-sortant"].translated_source_id is not None
    assert nat["pas-de-nat"].vendor_extensions["paloalto.no_translation"] is True
    assert not nat["pas-de-nat"].enabled
    other = {r.name: r for r in context(single, "vsys1").nat_rulebases[0].rules}
    assert other["pool-dynamique"].nat_type == NatType.DYNAMIC
    assert other["pool-dynamique"].comment == "Pool dynamique"
    assert other["statique-simple"].nat_type == NatType.STATIC
    assert other["multi-adresses"].translated_source_id is None
    assert "nat.destination-translation" in features(single)


def test_unparsed_blocks(multi: ParseResult) -> None:
    vsys1, vsys2 = context(multi, "vsys1"), context(multi, "vsys2")
    sections = {s.section: s for s in vsys1.sections}
    assert {"network/ike", "network/profiles", "rulebase/pbf", "log-settings", "mgt-config"} <= set(
        sections
    )
    assert [s.section for s in vsys2.sections] == ["display-name"]
    ike = sections["network/ike"]
    assert ike.config_path == (
        ("config", None),
        ("devices", None),
        ("entry", "localhost.localdomain"),
        ("network", None),
        ("ike", None),
    )
    assert ike.source_ref is not None and ike.source_ref.line_start is not None
    assert ike.origin is not None and ike.origin.level is OriginLevel.DEVICE
    assert {"section.raw", "unparsed"} <= set(features(multi))
    invalid = next(b for b in vsys1.unparsed if "adresse-invalide" in b.text)
    assert invalid.vendor_extensions[pan.EXT_PATH][-1] == ["address", None]  # type: ignore[index]


def test_config_without_vsys_gets_an_implicit_context() -> None:
    data = fixture_bytes("snippets/implicit_vsys.xml")
    result = parse_bytes(data)
    ctx = result.document.devices[0].contexts[0]
    assert ctx.name == "vsys1" and ctx.vendor_extensions[pan.EXT_IMPLICIT] is True
    assert by_name(ctx.addresses, "a").vendor_extensions[pan.EXT_SCOPE] == "shared"


# --- Cas limites ----------------------------------------------------------------------------


@pytest.fixture(scope="module")
def edge() -> ParseResult:
    return parse_bytes(fixture_bytes("edge_cases.xml"), "edge_cases.xml")


def test_edge_cases_admin(edge: ParseResult) -> None:
    vsys1, vsys2 = context(edge, "vsys1"), context(edge, "vsys2")
    admin = vsys1.admin_access
    assert admin is not None
    assert [a.name for a in admin.local_accounts] == ["ro"]
    assert admin.local_accounts[0].role == "superreader"
    assert admin.ntp_servers == ()  # secondaire sans primaire : conservé tel quel
    assert admin.snmp_versions == () and admin.session_timeout_minutes is None
    assert vsys2.admin_access is not None
    assert vsys2.admin_access.vendor_extensions["paloalto.services_only"] is True
    assert vsys2.admin_access.services[0].protocols == ("ssh",)
    assert features(edge).count("entry.rejected") == 2


def test_edge_cases_objects(edge: ParseResult) -> None:
    vsys1 = context(edge, "vsys1")
    assert "ignore" not in {a.name for a in vsys1.addresses}  # conteneur porteur d'attribut
    opaque = by_name(vsys1.address_groups, "grp-illisible")
    assert opaque.dynamic_filter == "unresolved:grp-illisible"
    assert by_name(vsys1.address_groups, "grp-ok").member_ids == (opaque.id,)
    assert {s.name for s in vsys1.services} == {"service-http", "service-https"}
    assert by_name(vsys1.service_groups, "sg-illisible").member_ids == ()
    assert by_name(vsys1.schedules, "vide").recurrence is None
    literal = by_name(vsys1.addresses, "192.0.2.77/24")
    assert literal.value == "192.0.2.0/24"
    assert literal.vendor_extensions[pan.EXT_VALUE] == "192.0.2.77/24"
    assert {"address-group.unreadable", "service-group.unreadable"} <= set(features(edge))


def test_edge_cases_policy(edge: ParseResult) -> None:
    vsys1 = context(edge, "vsys1")
    assert [r.name for r in vsys1.rulebases[0].rules] == ["r-ok"]  # source-user illisible
    assert vsys1.rulebases[0].rules[0].schedule_id is not None
    nat = {r.name: r for r in vsys1.nat_rulebases[0].rules}
    assert list(nat) == ["nat64"]  # <service> répété : règle bloquante
    assert nat["nat64"].nat_type == NatType.SOURCE
    assert nat["nat64"].translated_source_id is None
    assert nat["nat64"].translated_destination_id is None


def test_address_value_rejects_unknown_tags() -> None:
    with pytest.raises(ValueError, match="inconnu"):
        address_value("ip-autre", "192.0.2.1")


def test_incoherent_nir_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: object) -> object:
        raise ValueError("défaut simulé")

    monkeypatch.setattr(module, "_build_device", broken)
    with pytest.raises(ValidationError, match=module.INCOHERENT):
        parse_bytes(fixture_bytes("single_vsys.xml"))
