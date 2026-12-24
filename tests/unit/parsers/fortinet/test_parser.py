"""Parseur FortiOS : lecture des fixtures synthétiques mono- et multi-VDOM (ADR-0016)."""

from fwaudit.model.base import Vendor
from fwaudit.model.objects import AddressKind
from fwaudit.model.policy import Action, NatEvaluation, NatType, SecurityRule
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.fortinet import FortiosParser
from fwaudit.vendors import fortinet as ft
from tests.unit.parsers.fortinet.conftest import context, features, fixture_text


def _rules(result: ParseResult, name: str = "root") -> dict[str, SecurityRule]:
    return {rule.name: rule for rule in context(result, name).rulebases[0].rules}


def _names(elements: object) -> set[str]:
    return {e.name for e in elements}  # type: ignore[attr-defined]


def test_detection() -> None:
    parser = FortiosParser()
    assert parser.detect(fixture_text().encode())
    assert parser.detect(b"config system global\n    set hostname x\nend\n")
    assert parser.detect(b"# commentaire\nconfig global\nend\n")
    assert not parser.detect(b"<config><devices/></config>")
    assert not parser.detect(b"config firewall address\nend\n")
    assert not parser.detect(b"\xff\xfe")


def test_device_and_header(fortigate: ParseResult) -> None:
    device = fortigate.document.devices[0]
    assert device.vendor is Vendor.FORTINET
    assert (device.name, device.model, device.os_version) == ("fgt-lab-01", "FGT60F", "7.4.4")
    assert device.vendor_extensions[ft.EXT_VDOM_MODE] is False
    assert device.vendor_extensions[ft.EXT_CENTRAL] == "fortimanager"
    assert [c.name for c in device.contexts] == ["root"]
    assert device.contexts[0].kind == "vdom"
    assert fortigate.document.meta.parser == ft.PARSER_NAME
    assert "central_management" in features(fortigate)


def test_interfaces_and_zones(fortigate: ParseResult) -> None:
    ctx = context(fortigate)
    interfaces = {i.name: i for i in ctx.interfaces}
    assert interfaces["port1"].addresses == ("203.0.113.1/24",)
    assert interfaces["port4"].addresses == ()
    assert all(i.zone_id is not None for i in interfaces.values())
    assert _names(ctx.zones) == {"dmz-zone", "port1", "port2", "port4"}
    implicit = [z for z in ctx.zones if z.vendor_extensions.get(ft.EXT_INTERFACE_ZONE)]
    assert _names(implicit) == {"port1", "port2", "port4"}


def test_addresses(fortigate: ParseResult) -> None:
    ctx = context(fortigate)
    values = {(a.name, a.kind, a.value, a.value_end) for a in ctx.addresses}
    assert ("srv-web", AddressKind.HOST, "198.51.100.10", None) in values
    assert ("net-lan", AddressKind.NETWORK, "192.0.2.0/24", None) in values
    assert ("plage-dhcp", AddressKind.RANGE, "192.0.2.100", "192.0.2.150") in values
    assert ("site-public", AddressKind.FQDN, "www.example.com", None) in values
    assert ("srv6-web", AddressKind.HOST, "2001:db8:3::10", None) in values
    groups = {g.name: g for g in ctx.address_groups}
    assert len(groups["grp-serveurs"].member_ids) == 2
    assert groups["pays-test"].dynamic_filter == "unresolved:pays-test"
    assert {"address.unsupported", "address.unresolved"} <= set(features(fortigate))


def test_services_and_schedules(fortigate: ParseResult) -> None:
    ctx = context(fortigate)
    services = {(s.name, s.protocol) for s in ctx.services}
    assert {("HTTP", 6), ("DNS", 6), ("DNS", 17), ("PING", 1), ("GRE", 47)} <= services
    composite = next(g for g in ctx.service_groups if g.name == "DNS")
    assert composite.vendor_extensions[ft.EXT_COMPOSITE] is True
    source = next(s for s in ctx.services if s.name == "tcp-8443-src")
    assert source.source_ports
    assert ctx.vendor_extensions[ft.EXT_ANY_SERVICES] == {"ALL": {"category": ["General"]}}
    schedules = {s.name: s for s in ctx.schedules}
    assert schedules["heures-ouvrees"].recurrence is not None
    assert "08:00" in schedules["heures-ouvrees"].recurrence
    end = schedules["campagne-2025"].end
    assert end is not None
    assert (end.year, end.month, end.day, end.hour) == (2025, 3, 31, 18)


def test_policies(fortigate: ParseResult) -> None:
    rules = _rules(fortigate)
    assert list(rules) == [
        "lan-vers-internet",
        "publication-web",
        "tout-autorise",
        "admin-telnet",
        "5",
    ]
    nat = rules["lan-vers-internet"]
    assert nat.action is Action.ALLOW
    assert nat.log.at_end
    assert not nat.log.at_start
    assert nat.vendor_extensions[ft.EXT_NAT] is True
    assert nat.vendor_extensions[ft.EXT_SETTINGS] == {
        "uuid": ["11111111-2222-3333-4444-555555555555"],
        "ssl-ssh-profile": ["certificate-inspection"],  # n'est pas un profil de filtrage
    }
    assert len(nat.profile_ids) == 1  # av-profile seul
    assert nat.sources != "any"
    assert nat.destinations == "any"  # « all » prédéfini : toute la famille d'adresses
    assert rules["publication-web"].log.at_start
    assert rules["tout-autorise"].services == "any"
    assert not rules["tout-autorise"].log.at_end
    assert not rules["admin-telnet"].enabled
    assert rules["5"].action is Action.DENY
    assert rules["5"].vendor_extensions.get(ft.EXT_NAMED) is False
    rulebase = context(fortigate).rulebases[0]
    assert rulebase.implicit_action is Action.DENY


def test_nat(fortigate: ParseResult) -> None:
    rulebases = {r.name: r for r in context(fortigate).nat_rulebases}
    vip = rulebases["vip"]
    assert vip.evaluation is NatEvaluation.BEFORE_POLICY
    assert [(r.name, r.nat_type) for r in vip.rules] == [("vip-web", NatType.DESTINATION)]
    derived = rulebases["policy-nat"]
    assert derived.evaluation is NatEvaluation.AFTER_POLICY
    rule = derived.rules[0]
    assert rule.nat_type is NatType.SOURCE
    assert rule.vendor_extensions[ft.EXT_DERIVED] is True
    assert rule.translated_source_id is not None


def test_admin_access(fortigate: ParseResult) -> None:
    access = context(fortigate).admin_access
    assert access is not None
    assert access.banner == "Acces reserve au personnel autorise du laboratoire."
    assert access.ntp_servers == ("ntp.example.com",)
    assert access.syslog_servers == ("192.0.2.50",)
    assert access.snmp_versions == ("v2c",)
    assert access.session_timeout_minutes == 15
    assert [(a.name, a.role) for a in access.local_accounts] == [
        ("admin", "super_admin"),
        ("auditeur", "prof_admin"),
    ]
    assert all(a.password is not None for a in access.local_accounts)
    protocols = {s.protocols for s in access.services}
    assert ("ping", "https", "ssh", "http", "telnet") in protocols
    assert access.vendor_extensions[ft.EXT_SECTIONS]


def test_unparsed_and_secrets(fortigate: ParseResult) -> None:
    ctx = context(fortigate)
    blocks = {u.name: u.vendor_extensions for u in ctx.unparsed}
    assert blocks["pays-test"] == {
        ft.EXT_PATH: ["firewall address"],
        ft.EXT_POSITION: 5,
    }
    assert blocks["firewall local-in-policy"][ft.EXT_AFTER_POLICY] is True
    assert {"system central-management", "system dns", "firewall local-in-policy"} <= set(blocks)
    masked = next(i for i in fortigate.report.issues if i.feature == "secrets.masked")
    assert masked.explanation.startswith("3 ")
    serialized = fortigate.document.model_dump_json()
    for secret in ("NotARealHashValue", "AnotherFakeHash", "synthetic-community"):
        assert secret not in serialized


def test_multi_vdom(multi_vdom: ParseResult) -> None:
    device = multi_vdom.document.devices[0]
    assert device.vendor_extensions[ft.EXT_VDOM_MODE] is True
    assert [c.name for c in device.contexts] == ["root", "client-a"]
    root = context(multi_vdom)
    assert _names(root.interfaces) == {"mgmt", "port9"}
    assert "interface.vdom" in features(multi_vdom)
    client = context(multi_vdom, "client-a")
    zone = next(z for z in client.zones if z.name == "interne")
    assert len(zone.interface_ids) == 2
    joker = next(a for a in client.addresses if a.name == "joker")
    assert (joker.kind, joker.value, joker.value_end) == (
        AddressKind.WILDCARD,
        "198.51.100.0",
        ft.invert_mask("255.255.255.0"),  # masque générique du NIR (style Cisco)
    )


def test_multi_vdom_reports(multi_vdom: ParseResult) -> None:
    found = set(features(multi_vdom))
    assert {
        "address.unresolved",
        "service.unsupported",
        "policy.internet_service",
        "policy.service_negate",
        "schedule.unresolved",
        "zone.unresolved",
    } <= found
    client = context(multi_vdom, "client-a")
    proxy = next(u for u in client.unparsed if u.name == "proxy-http")
    assert proxy.vendor_extensions[ft.EXT_PATH] == ["vdom", "client-a", "firewall service custom"]
    assert "FakeRadiusSecret" not in multi_vdom.document.model_dump_json()
    rules = _rules(multi_vdom, "client-a")
    assert rules["vers-sdwan"].services == "any"
