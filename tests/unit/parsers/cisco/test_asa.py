"""Parseur ASA et FTD (``show running-config``)."""

import contextlib
import ipaddress

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.core.errors import FwauditError, ValidationError
from fwaudit.model.document import iter_elements
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressKind
from fwaudit.model.policy import Action, AddressSpace, MatchScope, NatType
from fwaudit.model.report import Severity
from fwaudit.parsers.cisco import AsaParser
from fwaudit.parsers.cisco.blocks import mask
from fwaudit.parsers.registry import PARSERS, detect_parser
from fwaudit.vendors import cisco

from .helpers import (
    BASE,
    BINDING,
    FIXTURES,
    KEY,
    ace,
    context,
    features,
    fixture,
    names,
    nat_rules,
    parse,
    request,
    rules,
)

WILDCARD = ipaddress.IPv4Address(0xFF)  # masque générique, calculé
VERSION = (
    "ASA" + " Version 9.16(4)\n"
)  # écrit en deux morceaux : garde-fou « aucune donnée réelle »


@pytest.mark.parametrize("name", ["asa.txt", "ftd.txt", "multi_context.txt"])
def test_detection(name: str) -> None:
    data = (FIXTURES / name).read_bytes()
    assert detect_parser(data).name == "cisco.asa"
    assert [p.name for p in PARSERS if p.detect(data)] == ["cisco.asa"]


def test_other_vendors_are_not_claimed() -> None:
    for vendor in ("paloalto", "fortinet", "checkpoint", "panorama"):
        for path in (FIXTURES.parent / vendor).iterdir():
            if path.is_file():
                assert not AsaParser().detect(path.read_bytes()), path


def test_unreadable_text_is_refused() -> None:
    with pytest.raises(ValidationError, match="UTF-8"):
        AsaParser().parse(request(b"\xff\xfe\x00"))


# --- Fixture ASA ----------------------------------------------------------------------------------


def test_secrets_never_reach_the_nir() -> None:
    for name in ("asa.txt", "ftd.txt", "multi_context.txt"):
        result = fixture(name)
        assert "NotAReal" not in result.document.model_dump_json()
        assert "NotAReal" not in result.report.model_dump_json()


def test_device_and_interfaces() -> None:
    result = fixture("asa.txt")
    device = result.document.devices[0]
    assert (device.name, device.model, device.os_version) == ("fw-siege", "ASAv", "9.16(4)")
    ctx = context(result)
    found = {i.name: i for i in ctx.interfaces}
    outside = found["GigabitEthernet0/0"]
    assert outside.addresses == ("203.0.113.2/24",)
    assert outside.comment == "Acces Internet"
    assert outside.vendor_extensions[cisco.EXT_SECURITY_LEVEL] == 0
    assert found["GigabitEthernet0/1"].addresses == ("192.0.2.1/25", "2001:db8:1::1/64")
    assert not found["GigabitEthernet0/3"].enabled and found["GigabitEthernet0/3"].zone_id is None
    assert [z.name for z in ctx.zones] == ["outside", "inside", "dmz"]


def test_objects_and_groups() -> None:
    ctx = context(fixture("asa.txt"))
    index = ContextIndex(ctx)
    ids = {element.name: element.id for element in iter_elements(ctx)}
    pool = index.resolve_addresses((ids["plage-vpn"],))
    assert sum(end - start + 1 for start, end in pool.v4.intervals) == 11
    servers = next(g for g in ctx.address_groups if g.name == "serveurs-internes")
    assert servers.comment == "Serveurs internes"
    assert names(ctx, servers.member_ids) == [
        "srv-web",
        "192.0.2.131",
        "198.51.100.0 255.255.255.240",
        "192.0.2.53",  # alias « name » résolu
    ]
    ntp = next(s for s in ctx.services if s.name == "svc-ntp")
    assert [(p.start, p.end) for p in ntp.source_ports] == [(1024, 65535)]
    assert [(p.start, p.end) for p in ntp.destination_ports] == [(123, 123)]
    mixed = next(g for g in ctx.service_groups if g.name == "mixte")
    assert names(ctx, mixed.member_ids) == ["svc-appli", "tcp/22", "udp/5000-5010", "icmp/8"]


def test_rules_follow_the_interface_then_the_global_list() -> None:
    result = fixture("asa.txt")
    ctx = context(result)
    assert [(r.name, r.match_scope) for r in ctx.rulebases] == [
        ("outside_in (outside)", MatchScope.INTERFACE_IN),
        ("inside_in (inside)", MatchScope.INTERFACE_IN),
        ("globale (global)", MatchScope.GLOBAL),
    ]
    assert ctx.rulebases[0].vendor_extensions[cisco.EXT_FALLS_THROUGH] is True
    found = rules(ctx)
    web = found["outside_in #1"]
    assert names(ctx, web.source_zones) == ["outside"] and web.destination_zones == "any"
    assert web.address_space is AddressSpace.POST_NAT
    assert web.comment == "Publication du site web"
    assert web.log.at_start and web.log.at_end
    assert names(ctx, found["inside_in #1"].services) == ["dns"]
    assert names(ctx, found["inside_in #3"].schedule_id) == "chantier"
    assert not found["inside_in #4"].enabled
    assert not found["inside_in #5"].log.at_end  # log disable
    assert names(ctx, found["inside_in #6"].users) == ["equipe-reseau"]
    assert "inside_in #7" not in found  # groupe non défini : conservée, jamais élargie
    blocking = [i for i in result.report.issues if i.severity is Severity.BLOCKING]
    assert [i.feature for i in blocking] == ["policy.unreadable"]


def test_nat_sections() -> None:
    ctx = context(fixture("asa.txt"))
    assert [b.name for b in ctx.nat_rulebases] == ["NAT manuel", "NAT objet", "NAT after-auto"]
    found = nat_rules(ctx)
    assert found["manuel #1"].nat_type is NatType.BIDIRECTIONAL
    assert names(ctx, found["manuel #2"].translated_source_id) == "plage-vpn"
    assert found["manuel #2"].comment == "vers partenaire"
    assert names(ctx, found["objet srv-web"].translated_source_id) == "srv-web-public"
    assert found["objet lan-siege"].nat_type is NatType.DYNAMIC
    assert not found["after-auto #1"].enabled


def test_administration() -> None:
    result = fixture("asa.txt")
    ctx = context(result)
    admin = ctx.admin_access
    assert admin is not None
    interfaces = {i.id: names(ctx, i.zone_id) for i in ctx.interfaces}
    assert {interfaces[s.interface_id]: s.protocols for s in admin.services} == {
        "inside": ("https", "ssh", "telnet"),
        "outside": ("https", "ssh"),
    }
    assert admin.banner is not None and admin.banner.count("\n") == 1
    assert (admin.ntp_servers, admin.syslog_servers) == (("192.0.2.52",), ("192.0.2.50",))
    assert admin.aaa_servers == ("192.0.2.60",)
    assert admin.snmp_versions == ("v2c", "v3")
    assert admin.session_timeout_minutes == 30
    assert [a.name for a in admin.local_accounts] == ["enable", "admin", "lecteur"]
    assert ctx.vendor_extensions[cisco.EXT_ADMIN_ANY] == ["https outside", "ssh outside"]


def test_ftd_rules_take_their_name_from_the_remarks() -> None:
    result = fixture("ftd.txt")
    ctx = context(result)
    assert result.document.devices[0].vendor_extensions[cisco.EXT_PLATFORM] == "ftd"
    found = rules(ctx)
    assert list(found) == [
        "Partenaire direct",
        "Navigation (1)",
        "Navigation (2)",
        "DEFAULT ACTION RULE",
    ]
    first = found["Navigation (1)"]
    assert names(ctx, first.source_zones) == ["INSIDE"]
    assert names(ctx, first.destination_zones) == ["OUTSIDE"]
    assert not first.log.at_start and first.log.at_end
    assert first.vendor_extensions[cisco.EXT_POLICY] == "Agence"
    assert first.vendor_extensions[cisco.EXT_SECTION] == "Mandatory"
    assert "ftd.inspected_rules" in features(result)


def test_several_contexts_in_one_file() -> None:
    result = fixture("multi_context.txt")
    device = result.document.devices[0]
    assert [(c.name, c.kind) for c in device.contexts] == [
        ("chassis", "system"),
        ("client-a", "context"),
        ("client-b", "context"),
    ]
    first, second = device.contexts[1:]
    assert first.vendor_extensions[cisco.EXT_IMPLICIT_PERMIT] == ["lan → wan"]
    assert cisco.EXT_IMPLICIT_PERMIT not in second.vendor_extensions
    # Une access-list partagée donne une base par interface, aux noms de règles distincts.
    assert list(rules(second)) == [
        "commune@lan #1",
        "commune@lan #2",
        "commune@dmz #1",
        "commune@dmz #2",
        "commune@dmz/out #1",
        "commune@dmz/out #2",
    ]
    assert rules(second)["commune@dmz/out #1"].source_zones == "any"


def test_contexts_without_distinct_names() -> None:
    result = parse(VERSION + "hostname a\n" + VERSION + "hostname a\n" + VERSION + "pager 1\n")
    assert [c.name for c in result.document.devices[0].contexts] == ["a", "a_2", "ciscoasa"]


# --- Entrées d'access-list ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "service"),
    [
        ("extended permit tcp any any eq www", ["tcp/80"]),
        ("extended permit tcp any eq 20 any", ["tcp/src:20"]),
        ("extended permit udp any any range 10 20", ["udp/10-20"]),
        ("extended permit tcp any any lt 1024", ["tcp/0-1023"]),
        ("extended permit tcp any any neq 80", ["tcp/0-79,81-65535"]),
        ("extended permit icmp any any", ["icmp"]),
        ("extended permit icmp any any unreachable 3", ["icmp/3/3"]),
        ("extended permit icmp6 any any echo-reply", ["icmp6/129"]),
        ("extended permit 112 any any", ["112"]),
        ("permit gre any any", ["gre"]),
        ("line 3 extended permit esp any any", ["esp"]),
        ("extended permit ip any any", "any"),
        ("extended permit tcp any any eq cmd", ["tcp/514"]),
        ("extended permit udp any any eq syslog", ["udp/514"]),
    ],
)
def test_services(entry: str, service: object) -> None:
    ctx = context(ace(entry))
    assert names(ctx, rules(ctx)["politique #1"].services) == service


@pytest.mark.parametrize(
    "entry",
    [
        "extended permit tcp any any eq inconnu",
        "extended permit tcp any any range 20 10",
        "extended permit tcp any any gt 65535",
        "extended permit tcp any any eq 70000",
        "extended permit tcp any",
        "extended permit tcp any any eq 80 surprise",
        "extended allow ip any any",
        "extended permit inconnu any any",
        f"extended permit ip 192.0.2.0 {WILDCARD} any",  # masque générique : sens inversé
        "extended permit ip host 192.0.2.300 any",
        "extended permit ip any any time-range absente",
        "extended permit object absent any any",
        "extended permit object-group vide any any eq 80",
        "extended permit icmp any any object-group web",
        "extended permit tcp any any object-group diag",
        "advanced permit ip any any rule-id 1 event-log parfois",
    ],
)
def test_unreadable_entries_are_kept_and_blocking(entry: str) -> None:
    extra = (
        "object-group protocol vide\n"
        "object-group service web tcp\n port-object eq 80\n"
        "object-group icmp-type diag\n icmp-object echo\n"
    )
    result = ace(entry, "extended deny ip any any", extra=extra)
    ctx = context(result)
    assert list(rules(ctx)) == ["politique #2"]
    assert any(i.severity is Severity.BLOCKING for i in result.report.issues)
    kept = [b for b in ctx.unparsed if b.vendor_extensions.get(cisco.EXT_BLOCK) == cisco.BLOCK_ACE]
    assert [b.text for b in kept] == [f"access-list politique {entry}"]


def test_ports_with_groups() -> None:
    extra = (
        "object-group protocol deux\n protocol-object tcp\n protocol-object udp\n"
        "object-group service ports tcp-udp\n port-object eq 53\n port-object range 80 81\n"
        "object-group service seul udp\n port-object eq 69\n"
    )
    ctx = context(
        ace(
            "extended permit object-group deux any any eq 53",
            "extended permit tcp any object-group ports any eq 90",
            "extended permit udp any any object-group ports",
            "extended permit udp any any object-group seul",
            extra=extra,
        )
    )
    found = rules(ctx)
    assert names(ctx, found["politique #1"].services) == ["tcp/53", "udp/53"]
    assert names(ctx, found["politique #2"].services) == ["tcp/src:53,80-81/90"]
    assert names(ctx, found["politique #3"].services) == ["udp/53,80-81"]
    assert names(ctx, found["politique #4"].services) == ["seul"]
    # Développés dans une règle : ces groupes servent, même si aucune ne les cite plus.
    used = {g.name: g.vendor_extensions.get(cisco.EXT_REFERENCED) for g in ctx.service_groups}
    assert used["deux"] and used["ports"] and not used["seul"]


def test_security_groups_make_a_rule_approximate() -> None:
    ctx = context(
        ace("extended permit ip security-group name RH any object-group-security srv any log")
    )
    rule = rules(ctx)["politique #1"]
    assert rule.vendor_extensions[cisco.EXT_APPROXIMATED]


def test_global_logging_level_applies_to_rules_without_log() -> None:
    entries = ("extended permit ip any any", "extended deny ip any any")
    logged = "logging enable\nlogging trap warnings\nlogging host inside 192.0.2.50\n"
    found = rules(context(ace(*entries, extra=logged)))
    assert [r.log.at_end for r in found.values()] == [False, True]
    assert not any(r.log.at_end for r in rules(context(ace(*entries))).values())


def test_last_access_group_wins() -> None:
    result = parse(
        BASE
        + "access-list a extended permit ip any any\naccess-list b extended deny ip any any\n"
        + "access-group a in interface inside\naccess-group b in interface inside\n"
    )
    ctx = context(result)
    assert [r.name for r in ctx.rulebases] == ["b (inside)"]
    assert "access-group a in interface inside" in {b.text for b in ctx.unparsed}


@pytest.mark.parametrize(
    "binding",
    [
        "access-group absente in interface inside",
        "access-group simple in interface inside",
        "access-group politique in interface inconnue",
    ],
)
def test_unusable_binding_is_blocking(binding: str) -> None:
    result = parse(
        BASE
        + "access-list politique extended permit ip any any\n"
        + "access-list simple standard permit any\n"
        + binding
        + "\n"
    )
    assert context(result).rulebases == ()
    assert "policy.access_group" in features(result)


# --- Objets illisibles ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "definition",
    [
        f"object network cible\n subnet 192.0.2.0 {WILDCARD}\n",
        "object network cible\n description sans valeur\n",
        "object network cible\n surprise 1\n",
        "object-group network cible\n group-object cible\n",
        "object-group network cible\n network-object inconnu 1\n",
        "object-group network cible\n surprise\n",
        "",
    ],
)
def test_unreadable_address_is_opaque(definition: str) -> None:
    """Une valeur inconnue n'est ni « any », ni vide : la règle vise un ensemble opaque."""
    result = ace("extended permit ip any object cible", extra=definition)
    ctx = context(result)
    rule = rules(ctx)["politique #1"]
    resolved = ContextIndex(ctx).resolve_addresses(rule.destinations)
    assert resolved.opaque
    assert "object.unresolved" in features(result)


@pytest.mark.parametrize(
    "definition",
    [
        "object service cible\n service tcp destination eq surprise\n",
        "object service cible\n description vide\n",
        "object service cible\n service tcp-udp destination eq 53\n",
        "object-group service cible\n port-object eq 80\n",
        "object-group service cible\n surprise\n",
        "object-group service cible\n group-object cible\n",
        "object-group service cible\n service-object tcp ailleurs eq 80\n",
    ],
)
def test_unreadable_service_keeps_the_rule_aside(definition: str) -> None:
    result = ace("extended permit object cible any any", extra=definition)
    assert not rules(context(result))
    assert {"policy.unreadable", "object.unresolved"} <= features(result)


def test_objects_covering_everything() -> None:
    extra = (
        "object service tout\n service ip\n"
        "object-group service large\n service-object ip\n service-object tcp destination eq 80\n"
        "object-group protocol protocoles\n protocol-object ip\n"
        "object-group service imbrique\n group-object large\n"
        "object-group service ancien\n service-object tcp eq 443\n"
        "object-group service deux\n service-object tcp-udp source eq 53 destination eq 53\n"
    )
    found = rules(
        context(
            ace(
                "extended permit object tout any any",
                "extended permit object-group large any any",
                "extended permit object-group protocoles any any",
                "extended permit object-group imbrique any any",
                "extended permit object-group ancien any any",
                "extended permit object-group deux any any",
                extra=extra,
            )
        )
    )
    assert [r.services == "any" for r in found.values()] == [True] * 4 + [False] * 2


def test_addresses_kinds() -> None:
    extra = (
        "object network six\n fqdn v6 six.example.com\n"
        "object-group network vers6\n network-object 2001:db8:5::/48\n"
        "object-group network interne\n network-object object six\n group-object vers6\n"
    )
    result = ace(
        "extended permit ip any object-group interne",
        "extended permit ip 2001:db8:7::/64 192.0.2.128 255.255.255.128",
        "extended permit ip any interface inside",
        "extended permit ip any interface dehors",
        extra=extra,
    )
    ctx = context(result)
    kinds = {a.name: a.kind for a in ctx.addresses}
    assert kinds["six"] is AddressKind.FQDN
    assert kinds["2001:db8:7::/64"] is AddressKind.NETWORK
    assert kinds["interface inside"] is AddressKind.HOST
    assert ContextIndex(ctx).resolve_addresses(rules(ctx)["politique #4"].destinations).opaque


def test_unreadable_schedules() -> None:
    extra = (
        "time-range a\n surprise\n"
        "time-range b\n absolute demain\n"
        "time-range c\n absolute end 23:59 31 December 2026\n"
        "time-range c\n periodic daily 0:00 to 1:00\n"
    )
    result = ace("extended permit ip any any time-range c", extra=extra)
    assert [s.name for s in context(result).schedules] == ["c"]
    assert "schedule.unreadable" in features(result)


# --- NAT ------------------------------------------------------------------------------------------

NAT_OBJECTS = (
    "object network reel\n host 192.0.2.10\nobject network public\n host 203.0.113.10\n"
    "object service http\n service tcp destination eq 80\n"
    "object service tout\n service ip\n"
)


def test_nat_forms() -> None:
    ctx = context(
        parse(
            BASE
            + NAT_OBJECTS
            + "nat (any,outside) source static reel public unidirectional\n"
            + "nat source static any any destination static public reel service http http\n"
            + "nat (inside,outside) source dynamic any pat-pool public round-robin interface\n"
            + "nat (outside,inside) source static any any destination static interface reel\n"
            + "nat (inside,outside) source dynamic any interface ipv6\n"
            + "object network reel\n"
            + " nat (inside,outside) static 203.0.113.11 service tcp https 8443 dns\n"
        )
    )
    found = nat_rules(ctx)
    assert found["manuel #1"].nat_type is NatType.STATIC
    assert found["manuel #1"].source_zones == "any"
    assert names(ctx, found["manuel #2"].translated_destination_id) == "reel"
    assert names(ctx, found["manuel #2"].original_services) == ["http"]
    assert names(ctx, found["manuel #4"].original_destinations) == ["interface outside"]
    auto = found["objet reel"]
    assert names(ctx, auto.translated_source_id) == "203.0.113.11"
    assert names(ctx, auto.original_services) == ["tcp/src:443"]


@pytest.mark.parametrize(
    "command",
    [
        "nat (inside,outside) 1 192.0.2.0 255.255.255.0",
        "nat (inside,ailleurs) source static reel public",
        "nat (inside,outside) source mobile reel public",
        "nat (inside,outside) source static reel public destination dynamic public reel",
        "nat source static any any destination static interface reel",
        "nat (inside,outside) source static reel public surprise",
        "nat (inside",
        "object network reel\n nat (inside,outside) static public surprise",
    ],
)
def test_unreadable_nat_is_kept(command: str) -> None:
    result = parse(BASE + NAT_OBJECTS + command + "\n")
    ctx = context(result)
    assert not ctx.nat_rulebases and "nat.unreadable" in features(result)
    assert command in {block.text for block in ctx.unparsed}


def test_nat_older_than_8_3_is_blocking() -> None:
    result = parse(BASE + "global (outside) 1 interface\nstatic (inside,outside) 1 2\n")
    assert "nat.legacy" in features(result)


# --- Système --------------------------------------------------------------------------------------


def test_routes_and_interfaces_edge_cases() -> None:
    result = parse(
        BASE
        + "interface GigabitEthernet0/2\n nameif dhcp\n security-level 5\n"
        + " ip address dhcp setroute\n ip address 192.0.2.999 255.255.255.0\n"
        + "interface GigabitEthernet0/2\n nameif doublon\n"
        + "route inside 198.51.100.0 255.255.255.0 192.0.2.9\n"
        + "route inside 198.51.100.0 255.255.255.0 192.0.2.8 5\n"
        + "route inside 198.51.100.1 255.255.255.0 192.0.2.9\n"
        + "route ailleurs 0.0.0.0 0.0.0.0 192.0.2.9\n"
        + "route inside 0.0.0.0 0.0.0.0 192.0.2.9 tunneled\n"
    )
    ctx = context(result)
    assert len(ctx.interfaces) == 3
    assert ctx.interfaces[2].addresses == ()
    assert "198.51.100.0/24" in {route.destination for route in ctx.routes}
    assert any(block.name == "route" for block in ctx.unparsed)


def test_administration_edge_cases() -> None:
    result = parse(
        BASE
        + "object-group network admins\n network-object 192.0.2.0 255.255.255.0\n"
        + "ssh 2001:db8::/32 inside\nssh ::/0 inside\nssh 0.0.0.0 0.0.0.0 ailleurs\n"
        + "http 192.0.2.0 255.255.255.0 inside\n"  # serveur HTTP non activé
        + "username sans-secret nopassword\nenable password NotARealValue level 5\n"
        + "snmp-server host inside 192.0.2.7 version 3 supervision\n"
        + "logging host inside 192.0.2.8\n"  # journalisation non activée
        + "banner asdm Texte\n"
    )
    ctx = context(result)
    admin = ctx.admin_access
    assert admin is not None
    assert [s.protocols for s in admin.services] == [("ssh",)]
    assert admin.session_timeout_minutes == 5  # valeur par défaut
    assert admin.syslog_servers == ()
    assert "enable level 5" in {a.name for a in admin.local_accounts}
    assert ctx.vendor_extensions[cisco.EXT_ADMIN_ANY] == ["ssh inside"]


# --- Masquage -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "username a password NotARealValue pbkdf2",
        "enable password 8 NotARealValue",
        " ospf message-digest-key 1 md5 NotARealValue",
        " authentication key eigrp 1 NotARealValue key-id 2",
        " ikev2 remote-authentication pre-shared-key NotARealValue",
        "snmp-server user a b v3 auth sha NotARealValue priv aes 256 NotARealValue",
        "snmp-server user a b v3 auth md5 NotARealValue priv des NotARealValue",
        "ntp authentication-key 1 md5 NotARealValue",
        " ldap-login-password NotARealValue",
        "  config-url ftp://a:NotARealValue@192.0.2.1/x",
        "crypto isakmp key NotARealValue address 192.0.2.1",
    ],
)
def test_masked_secrets(line: str) -> None:
    text, count = mask(line, KEY, "router ospf 1" if "ospf" in line else "")
    assert count and "NotARealValue" not in text
    assert mask(text, KEY)[0] == text  # déjà masqué : inchangé


@pytest.mark.parametrize(
    "line",
    [
        "banner login password obligatoire",
        "access-list a remark key secret",
        "ntp server 192.0.2.1 key 1",
        "password encryption aes",
        "ssh key-exchange group dh-group14-sha256",
        " protocol esp integrity sha-256",
        "crypto ipsec ikev1 transform-set t esp-aes esp-sha-hmac",
        "username a password *****",
    ],
)
def test_lines_without_secret(line: str) -> None:
    assert mask(line, KEY) == (line, 0)


# --- Robustesse -----------------------------------------------------------------------------------


@given(data=st.binary(max_size=400))
def test_random_bytes_never_crash(data: bytes) -> None:
    for content in (data, BASE.encode() + data):
        with contextlib.suppress(FwauditError):
            AsaParser().parse(request(content))


_VOCABULARY = (
    "access-list politique extended permit deny any host 192.0.2.1 255.255.255.0 eq 80 range "
    "log object object-group a b tcp ip icmp interface inside nat source static dynamic "
    "nameif ssh route password key community time-range service network remark username"
)
_WORDS = st.sampled_from(_VOCABULARY.split())


@given(lines=st.lists(st.lists(_WORDS, max_size=9).map(" ".join), max_size=12))
def test_random_commands_never_crash(lines: list[str]) -> None:
    result = parse(BASE + "\n".join(lines) + "\n" + BINDING)
    for rule in rules(context(result)).values():
        assert rule.action in {Action.ALLOW, Action.DENY}
