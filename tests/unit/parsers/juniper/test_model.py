"""Du texte Junos au NIR : objets, politique, NAT, système."""

import ipaddress

import pytest

from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import Action, AddressSpace, NatType
from fwaudit.model.report import Severity
from fwaudit.vendors import juniper
from tests.unit.parsers.cisco.helpers import context, features, names, nat_rules, rules
from tests.unit.parsers.juniper.helpers import GLOBAL, PAIR, fixture, junos, parse, policy

BOOK = "security address-book global"


# --- Fixture principale --------------------------------------------------------------------------


def test_policies_of_the_fixture() -> None:
    ctx = context(fixture("srx.set"))
    (base,) = ctx.rulebases
    found = rules(ctx)
    assert base.implicit_action is Action.DENY
    assert list(found)[-2:] == ["hors-imprimantes", "rejet-final"]  # politiques globales après
    web = found["web-entrant"]
    assert web.address_space is AddressSpace.POST_NAT
    assert (web.log.at_start, web.log.at_end) == (True, True)
    assert names(ctx, web.schedule_id) == "heures-ouvrees"
    assert names(ctx, web.profile_ids) == ["ips-dmz"]
    assert web.vendor_extensions[juniper.EXT_OPTIONS] == ["count"]
    assert not found["ancienne"].enabled
    negated = found["hors-imprimantes"]
    assert negated.negate_destination and negated.action is Action.REJECT
    assert names(ctx, negated.source_zones) == ["trust", "dmz"]


def test_zone_book_comes_before_the_global_one() -> None:
    ctx = context(fixture("srx.set"))
    index = ContextIndex(ctx)
    found = rules(ctx)
    towards_untrust = index.resolve_addresses(found["dns"].destinations)
    towards_dmz = index.resolve_addresses(found["web-entrant"].destinations)
    assert towards_untrust != towards_dmz
    books = {a.value: a.vendor_extensions.get(juniper.EXT_BOOK) for a in ctx.addresses}
    assert books["203.0.113.80"] == "partenaires" and books["192.0.2.10"] is None


def test_nat_of_the_fixture() -> None:
    ctx = context(fixture("srx.set"))
    assert [(b.name, b.order) for b in ctx.nat_rulebases] == [
        ("nat static", 0),
        ("nat destination", 1),
        ("nat source", 2),
    ]
    found = nat_rules(ctx)
    static = found["messagerie"]
    assert static.nat_type is NatType.BIDIRECTIONAL
    assert names(ctx, static.original_sources) == ["192.0.2.25"]
    assert names(ctx, static.translated_source_id) == "203.0.113.25"
    published = found["publier-web"]
    assert names(ctx, published.original_services) == ["tcp/443"]
    assert names(ctx, published.translated_service_id) == "tcp/8443"
    exempt = found["exempter"]
    assert exempt.translated_source_id is None
    assert exempt.vendor_extensions[juniper.EXT_NAT_OFF] is True
    assert found["reste"].nat_type is NatType.SOURCE


def test_administration_of_the_fixture() -> None:
    ctx = context(fixture("srx.set"))
    admin = ctx.admin_access
    assert admin is not None
    ports = {names(ctx, s.interface_id): s.protocols for s in admin.services}
    # Telnet est admis par la zone, mais n'est pas activé sous « system services ».
    assert ports["ge-0/0/1.0"] == ("https", "ping", "ssh")
    assert ports["ge-0/0/0.0"] == ("ike",)
    assert ports["fxp0.0"] == ("https", "netconf", "ssh")
    assert admin.banner == "Acces reserve\nToute connexion est journalisee"
    assert admin.session_timeout_minutes == 15
    assert admin.snmp_versions == ("v2c",) and len(admin.snmp_communities) == 1
    assert {a.name for a in admin.local_accounts} == {"root", "exploitation"}
    assert all(a.password for a in admin.local_accounts)
    assert ctx.vendor_extensions[juniper.EXT_NO_SCREEN] == ["trust", "dmz"]


# --- Objets --------------------------------------------------------------------------------------


def test_address_forms() -> None:
    mask = str(ipaddress.IPv4Address(0xFFFFFF00))
    ctx = context(
        junos(
            f"{BOOK} address w wildcard-address 192.0.2.5/{mask}",
            f"{BOOK} address un range-address 192.0.2.7 to 192.0.2.7",
            f"{BOOK} address vide description seul",
            f"{BOOK} address drole forme inconnue",
            *policy("p", "match source-address any-ipv4", "match destination-address any-ipv6"),
        )
    )
    found = {a.name: a for a in ctx.addresses}
    assert found["w"].value_end == str(ipaddress.IPv4Address(255))
    assert found["un"].kind.value == "host"
    assert found["any-ipv4"].value == "0.0.0.0/0" and found["any-ipv6"].value == "::/0"
    opaque = {g.name for g in ctx.address_groups if g.dynamic_filter}
    assert opaque == {"vide", "drole"}


def test_unknown_and_recursive_sets_are_never_any() -> None:
    result = junos(
        f"{BOOK} address-set a address-set b",
        f"{BOOK} address-set b address-set a",
        f"{BOOK} address-set c address absent",
        *policy("p", "match source-address inconnue", "match destination-address c"),
    )
    ctx = context(result)
    rule = rules(ctx)["p"]
    for refs in (rule.sources, rule.destinations):
        resolved = ContextIndex(ctx).resolve_addresses(refs)
        assert not resolved.is_any and resolved.opaque
    assert "object.unresolved" in features(result)


def _services(*statements: str, name: str = "a") -> tuple[set[str], list[object]]:
    """Contenu des services d'une règle citant ``name``, et ses notes."""
    ctx = context(junos(*statements, *policy("p", f"match application {name}")))
    rule = rules(ctx)["p"]
    index = ContextIndex(ctx)
    leaves = {
        s.name
        for s in ctx.services
        if index.resolve_services((s.id,)).issubset(index.resolve_services(rule.services))
    }
    notes = rule.vendor_extensions.get(juniper.EXT_APPROXIMATED, [])
    assert isinstance(notes, list)
    return leaves, list(notes)


def test_application_terms_and_sets() -> None:
    app = "applications application a"
    leaves, notes = _services(
        f"{app} term t1 protocol tcp source-port 1024-65535 destination-port https",
        f"{app} term t2 protocol 58 icmp6-type echo-request",
        f"{app} term t3 protocol gre",
    )
    assert leaves == {"tcp/src:1024-65535/443", "icmp6/128", "gre"} and not notes
    leaves, _ = _services(
        "applications application-set a application junos-ssh",
        "applications application-set a application-set s",
        "applications application-set s application junos-cifs",
        "applications application-set s description Partage",
    )
    assert "junos-ssh" in leaves and "junos-netbios-session" in leaves


@pytest.mark.parametrize(
    ("statements", "name", "note"),
    [
        ((), "junos-inexistante", "définition n'est pas connue"),
        ((), "absente", "non définie"),
        (("applications application a destination-port 80",), "a", "protocole non précisé"),
        (("applications application a protocol tcp destination-port x",), "a", "non compris"),
        (("applications application a protocol tcp destination-port 70000",), "a", "non compris"),
        (("applications application a protocol tcp uuid u",), "a", "uuid"),
        ((), "junos-ms-rpc-tcp", "RPC"),
        ((), "junos-sun-rpc-any", "RPC"),
        (
            (
                "applications application-set a application-set b",
                "applications application-set b application-set a",
            ),
            "a",
            "se contient",
        ),
    ],
)
def test_uncertain_applications_are_noted(
    statements: tuple[str, ...], name: str, note: str
) -> None:
    _, notes = _services(*statements, name=name)
    assert any(note in str(text) for text in notes)


def test_exported_defaults_define_predefined_applications() -> None:
    group = "groups junos-defaults applications"
    leaves, notes = _services(
        f"{group} application junos-perso protocol tcp",
        f"{group} application junos-perso destination-port 9999",
        name="junos-perso",
    )
    assert leaves == {"junos-perso"} and not notes


def test_schedules() -> None:
    dated = "schedulers scheduler dated start-date 2026-01-02.08:00 stop-date 2026-02-03.18:00"
    yearless = "schedulers scheduler court start-date 01-02.08:00 stop-date 02-03.18:00"
    ctx = context(junos(dated, yearless, *policy("p", "scheduler-name absent")))
    found = {s.name: s for s in ctx.schedules}
    assert found["dated"].start is not None and found["dated"].recurrence is None
    assert found["court"].start is None and "01-02.08:00" in str(found["court"].recurrence)
    rule = rules(ctx)["p"]
    assert rule.schedule_id is None
    assert "absent" in str(rule.vendor_extensions[juniper.EXT_APPROXIMATED])


# --- Politique -----------------------------------------------------------------------------------


def test_policy_criteria_outside_the_model_are_noted() -> None:
    ctx = context(
        junos(
            *policy(
                "p",
                "match source-identity compta",
                "match dynamic-application junos:SSL",
                "match url-category Enhanced_News",
                "then permit tunnel ipsec-vpn siege",
                "then permit tcp-options syn-check-required",
                "then permit application-services ssl-proxy profile-name inspection",
                "then permit application-services idp",
            )
        )
    )
    rule = rules(ctx)["p"]
    assert names(ctx, rule.users) == ["compta"]
    assert names(ctx, rule.applications) == ["junos:SSL"]
    assert names(ctx, rule.profile_ids) == ["inspection", "idp"]
    notes = rule.vendor_extensions[juniper.EXT_APPROXIMATED]
    assert notes == ["critère url-category", "envoi dans un tunnel VPN"]
    assert rule.vendor_extensions[juniper.EXT_OPTIONS] == ["permit tcp-options"]


def test_policy_without_application_or_action() -> None:
    result = junos(
        f"{PAIR} sans-appli match source-address any",
        f"{PAIR} sans-appli match destination-address any",
        f"{PAIR} sans-appli match dynamic-application any",
        f"{PAIR} sans-appli then permit",
        f"{PAIR} sans-action match source-address any",
        f"{GLOBAL} sans-adresse then deny",
    )
    ctx = context(result)
    found = rules(ctx)
    assert list(found) == ["sans-appli"]
    assert found["sans-appli"].services == "any"
    assert juniper.EXT_APPROXIMATED in found["sans-appli"].vendor_extensions
    kept = [b for b in ctx.unparsed if b.vendor_extensions.get(juniper.EXT_BLOCK) == "policy"]
    assert [b.name for b in kept] == ["politique sans-action", "politique sans-adresse"]
    blocking = [i for i in result.report.issues if i.severity is Severity.BLOCKING]
    assert len(blocking) == 2


def test_deactivated_parents_disable_their_policies() -> None:
    text = "".join(f"set {line}\n" for line in policy("p"))
    result = parse(
        text
        + "deactivate security policies from-zone trust to-zone untrust\n"
        + f"deactivate {GLOBAL} jamais-definie\n"
    )
    found = rules(context(result))
    assert list(found) == ["p"] and not found["p"].enabled


def test_default_policy_and_absent_policies() -> None:
    allowed = context(junos(*policy("p"), "security policies default-policy permit-all"))
    assert allowed.rulebases[0].implicit_action is Action.ALLOW
    empty = junos()
    assert "policy.absent" in features(empty)
    assert context(empty).rulebases[0].implicit_action is Action.DENY


def test_modes_and_filters_are_reported() -> None:
    result = junos(
        "security forwarding-options family inet6 mode packet-based",
        "security forwarding-options family mpls mode flow-based",
        "firewall family inet filter f term t then discard",
        "routing-instances r instance-type virtual-router",
        *policy("p"),
    )
    assert context(result).vendor_extensions[juniper.EXT_PACKET_MODE] == ["inet6"]
    assert {"policy.packet_mode", "firewall.filter", "routing.instances"} <= features(result)


# --- NAT -----------------------------------------------------------------------------------------


def _nat(kind: str, *tails: str, zone: str = "zone trust") -> list[str]:
    head = f"security nat {kind} rule-set rs"
    to = [f"{head} to zone untrust"] if kind == "source" else []
    return [f"{head} from {zone}", *to, *(f"{head} {tail}" for tail in tails)]


def test_most_specific_rule_set_comes_first() -> None:
    head = "security nat destination rule-set"
    pool = "security nat destination pool p address 192.0.2.10/32"
    statements = [pool]
    contexts = ("routing-instance r", "zone untrust", "interface ge-0/0/0.0", "interface ge-0/0/9")
    for number, where in enumerate(contexts):
        statements += [
            f"{head} s{number} from {where}",
            f"{head} s{number} rule r{number} match destination-address 203.0.113.9/32",
            f"{head} s{number} rule r{number} then destination-nat pool p",
        ]
    ctx = context(junos(*statements))
    assert list(nat_rules(ctx)) == ["r2", "r3", "r1", "r0"]
    assert names(ctx, nat_rules(ctx)["r2"].source_zones) == ["untrust"]
    assert nat_rules(ctx)["r3"].source_zones == "any"
    assert juniper.EXT_APPROXIMATED in nat_rules(ctx)["r0"].vendor_extensions
    assert juniper.EXT_APPROXIMATED not in nat_rules(ctx)["r1"].vendor_extensions


def test_source_pools() -> None:
    pool = "security nat source pool"
    ctx = context(
        junos(
            f"{BOOK} address reseau 192.0.2.0/24",
            f"{pool} fixe address 203.0.113.30/32",
            f"{pool} fixe port no-translation",
            f"{pool} deux address 203.0.113.40/32",
            f"{pool} deux address 203.0.113.44/32",
            *_nat(
                "source",
                "rule a match source-address-name reseau",
                "rule a match destination-address any-unicast",
                "rule a then source-nat pool fixe",
                "rule b match source-address 192.0.2.0/25",
                "rule b match protocol tcp",
                "rule b match destination-port 80 to 90",
                "rule b then source-nat pool deux",
                "rule c match application junos-ssh",
                "rule c then source-nat interface",
                "rule d match destination-port 53",
                "rule d then source-nat interface",
            ),
        )
    )
    found = nat_rules(ctx)
    assert found["a"].nat_type is NatType.DYNAMIC
    assert names(ctx, found["a"].original_sources) == ["reseau"]
    assert found["a"].vendor_extensions[juniper.EXT_OPTIONS] == ["port no-translation"]
    assert names(ctx, found["b"].translated_source_id) == "deux"
    assert names(ctx, found["b"].original_services) == ["tcp/80-90"]
    assert names(ctx, found["c"].original_services) == ["junos-ssh"]
    assert names(ctx, found["d"].original_services) == ["tcp/53", "udp/53"]


def test_static_with_a_port_and_destination_off() -> None:
    destination = "security nat destination pool p"
    ctx = context(
        junos(
            f"{destination} address 192.0.2.10/32 port 8080",
            *_nat(
                "static",
                "rule s match destination-address 203.0.113.9/32",
                "rule s match destination-port 443",
                "rule s then static-nat prefix 192.0.2.9/32 mapped-port 8443",
                "rule n match destination-address 203.0.113.8/32",
                "rule n then static-nat prefix 192.0.2.8/32 routing-instance r",
            ),
            *_nat(
                "destination",
                "rule off match destination-address 203.0.113.7/32",
                "rule off then destination-nat off",
                "rule p match destination-address 203.0.113.6/32",
                "rule p then destination-nat pool p",
            ),
        )
    )
    found = nat_rules(ctx)
    assert found["s"].nat_type is NatType.DESTINATION
    assert names(ctx, found["s"].translated_service_id) == "tcp/8443"
    assert "autre instance" in str(found["n"].vendor_extensions[juniper.EXT_APPROXIMATED])
    assert found["off"].translated_destination_id is None
    # Sans protocole précisé, Junos traduit TCP et UDP : le NIR n'en porte qu'un, c'est noté.
    assert names(ctx, found["p"].translated_service_id) == "tcp/8080"
    assert "plusieurs protocoles" in str(found["p"].vendor_extensions)


@pytest.mark.parametrize(
    ("kind", "tails", "reason"),
    [
        ("source", ("rule r match truc x", "rule r then source-nat off"), "critère « truc »"),
        ("source", ("rule r then source-nat pool nul",), "non défini"),
        ("source", ("rule r then source-nat pool vide",), "sans adresse"),
        ("source", ("rule r then source-nat pool faux",), "non compris"),
        ("source", ("rule r then source-nat pool decale",), "décalage"),
        ("source", ("rule r match source-address 192.0.2.0/24",), "traduction absente"),
        (
            "source",
            ("rule r match source-address pas-une-adresse", "rule r then source-nat off"),
            "« pas-une-adresse » non comprise",
        ),
        ("static", ("rule r then static-nat inet",), "NAT64"),
    ],
)
def test_unreadable_nat_is_set_aside(kind: str, tails: tuple[str, ...], reason: str) -> None:
    pool = "security nat source pool"
    result = junos(
        f"{pool} vide description rien",
        f"{pool} faux address illisible",
        f"{pool} decale address 203.0.113.0/28",
        f"{pool} decale host-address-base 192.0.2.0/28",
        *_nat(kind, *tails),
    )
    ctx = context(result)
    assert not nat_rules(ctx)
    (block,) = [b for b in ctx.unparsed if b.vendor_extensions.get(juniper.EXT_BLOCK) == "nat"]
    assert reason in block.reason
    assert "nat.unreadable" in features(result)


def test_deactivated_nat() -> None:
    text = "".join(f"set {x}\n" for x in _nat("source", "rule r then source-nat interface"))
    head = "deactivate security nat"
    one = parse(f"{text}{head} source rule-set rs rule r\n{head} source rule-set rs rule absente\n")
    assert not nat_rules(context(one))["r"].enabled
    assert not context(parse(f"{text}{head}\n")).nat_rulebases


# --- Système -------------------------------------------------------------------------------------


def test_interfaces_and_zones() -> None:
    result = junos(
        "interfaces ge-0/0/3 disable",
        "interfaces ge-0/0/3 unit 0 family inet address 198.51.100.1/24",
        "interfaces ge-0/0/3 unit 1 family inet address illisible",
        "security zones security-zone lab interfaces ge-0/0/3",
        "security zones security-zone tout interfaces all",
    )
    ctx = context(result)
    ports = {i.name: i for i in ctx.interfaces}
    assert not ports["ge-0/0/3.0"].enabled
    assert names(ctx, ports["ge-0/0/3.0"].zone_id) == "lab"
    assert ports["ge-0/0/3.1"].addresses == ()
    assert {"zone.all_interfaces", "interface.address"} <= features(result)


def test_routes() -> None:
    static = "routing-options static route"
    result = junos(
        f"{static} 198.51.100.0/24 next-hop 192.0.2.8",
        f"{static} 198.51.100.0/24 next-hop 192.0.2.9",
        f"{static} 198.51.100.0/24 qualified-next-hop 192.0.2.7 preference 50",
        f"{static} 203.0.113.0/25 reject",
        f"{static} defaut next-hop 192.0.2.9",
        "routing-options rib inet6.0 static route ::/0 next-hop 2001:db8::1",
    )
    found = [(r.destination, r.gateway, r.metric) for r in context(result).routes]
    assert found == [
        ("198.51.100.0/24", "192.0.2.8", 5),
        ("198.51.100.0/24", "192.0.2.9", 5),
        ("198.51.100.0/24", "192.0.2.7", 50),
        ("::/0", "2001:db8::1", 5),
    ]
    assert "route.special" in features(result)


def _open(*statements: str) -> dict[str, tuple[str, ...]]:
    ctx = context(junos(*statements))
    admin = ctx.admin_access
    return {names(ctx, s.interface_id): s.protocols for s in admin.services} if admin else {}


def test_inbound_services() -> None:
    zone = "security zones security-zone trust"
    inbound = "host-inbound-traffic system-services"
    # Sans « system services » dans le fichier, rien ne permet d'exclure un service.
    assert _open(f"{zone} {inbound} telnet") == {"ge-0/0/1.0": ("telnet",)}
    # Le réglage d'une interface remplace celui de la zone.
    override = _open(
        "system services ssh",
        f"{zone} {inbound} all",
        f"{zone} interfaces ge-0/0/1.0 {inbound} ping",
    )
    assert override == {"ge-0/0/1.0": ("ping",)}
    everything = _open(
        "system services ssh", f"{zone} {inbound} any-service", f"{zone} {inbound} ping except"
    )
    assert "ssh" in everything["ge-0/0/1.0"]
    assert not {"telnet", "ping"} & set(everything["ge-0/0/1.0"])


def _timeout(*statements: str) -> int | None:
    admin = context(junos(*statements)).admin_access
    assert admin is not None
    return admin.session_timeout_minutes


def test_session_timeout() -> None:
    login = "system login"
    users = [f"{login} user a class c1", f"{login} user b class c2"]
    assert _timeout(f"{login} idle-timeout 7", *users) == 7
    assert _timeout(f"{login} class c1 idle-timeout 5", *users) is None
    assert (
        _timeout(f"{login} class c1 idle-timeout 5", f"{login} class c2 idle-timeout 20", *users)
        == 20
    )


def test_other_administration() -> None:
    admin = context(
        junos(
            "system services ssh root-login allow",
            "system tacplus-server 192.0.2.60 secret NotARealTacacs",
            "snmp v3 usm local-engine user u authentication-none",
            "system login user cle authentication ssh-rsa NotARealPublicKey",
        )
    ).admin_access
    assert admin is not None
    assert admin.vendor_extensions[juniper.EXT_ROOT_LOGIN] == "allow"
    assert admin.aaa_servers == ("192.0.2.60",)
    assert admin.snmp_versions == ("v3",)
    assert admin.local_accounts[0].password is None
