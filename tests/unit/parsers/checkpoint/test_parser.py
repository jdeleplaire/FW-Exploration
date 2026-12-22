"""Politique Check Point : objets, colonnes, couches, NAT et rattachement aux passerelles."""

import json

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.objects import AddressKind
from fwaudit.model.policy import Action, NatType
from fwaudit.model.report import Severity
from fwaudit.parsers.checkpoint import CheckpointParser, policy
from fwaudit.parsers.registry import detect_parser
from fwaudit.vendors import checkpoint as cp

from .helpers import (
    FIXTURES,
    archive,
    device_named,
    export,
    features,
    first_context,
    host,
    layer,
    names,
    nat_rule,
    obj,
    package,
    parse,
    rule,
    rules_of,
)

MANAGEMENT = (FIXTURES / "management_export.json").read_bytes()
MULTI_DOMAIN = (FIXTURES / "multi_domain.json").read_bytes()


# --- Détection ---------------------------------------------------------------------------------


def test_detection() -> None:
    parser = CheckpointParser()
    assert detect_parser(MANAGEMENT).name == "checkpoint.management"
    assert parser.detect(archive({"a.json": b"{}"}))
    assert not parser.detect(b'{"type": "autre"}')
    assert not parser.detect(b"set hostname x")


@pytest.mark.parametrize("value", [{}, [], {"a": 1}, "texte"])
def test_file_without_policy_is_refused(value: object) -> None:
    with pytest.raises(ValidationError, match="aucune politique"):
        parse(value)


# --- Passerelles et paquets --------------------------------------------------------------------


def test_one_device_per_gateway() -> None:
    result = parse(MANAGEMENT)
    assert {d.name for d in result.document.devices} == {
        "gw-siege",
        "gw-agence",
        "Serveur de management Check Point",
    }
    siege = device_named(result.document, "gw-siege")
    assert (siege.os_version, siege.model) == ("R81.20", "Open server")
    assert [i.name for i in siege.contexts[0].interfaces] == ["eth0", "eth1"]
    installed = {
        name: {r.name for r in device_named(result.document, name).contexts[0].rulebases[0].rules}
        for name in ("gw-siege", "gw-agence")
    }
    assert installed["gw-siege"] - installed["gw-agence"] == {"Siège seul"}
    assert installed["gw-agence"] - installed["gw-siege"] == {"Agence seule"}


def test_multi_domain_server() -> None:
    """Chaque domaine garde ses objets homonymes ; la couche globale encadre celle du domaine."""
    document = parse(MULTI_DOMAIN).document
    expected = {
        "gw-a": ["Supervision", "Application A", "Fin A", "Refus global"],
        "gw-b": ["Supervision", "Application B", "Interne", "Refus global"],
        "vs-b": ["Supervision", "Application B", "Interne", "Refus global"],
        "Reserve": ["Application B", "Interne"],
    }
    for name, rules in expected.items():
        context = device_named(document, name).contexts[0]
        assert [r.name for r in context.rulebases[0].rules] == rules
    values = {
        name: {
            a.value
            for a in device_named(document, name).contexts[0].addresses
            if a.name == "srv-app"
        }
        for name in ("gw-a", "gw-b")
    }
    assert values == {"gw-a": {"192.0.2.31"}, "gw-b": {"192.0.2.41"}}
    management = device_named(document, "Serveur de management Check Point")
    assert [c.name for c in management.contexts] == ["Domaine-A", "Domaine-B"]


def test_gateway_targeted_by_several_packages() -> None:
    gateway = obj("gw", "simple-gateway", **{"ipv4-address": "192.0.2.1"})
    value = export(
        rule("r1"),
        objects=(gateway,),
        packages=[
            package("P1", "Network", **{"installation-targets": "all"}),
            package("P2", "Network", **{"installation-targets": ["u-gw"]}),
        ],
    )
    result = parse(value)
    assert {d.name for d in result.document.devices} >= {"gw (P1)", "gw (P2)"}
    assert "policy.targets" in features(result)
    gateway["policy"] = {"access-policy-name": "P2"}
    result = parse(value)
    assert {d.name for d in result.document.devices} >= {"gw", "P1"}


def test_install_on_follows_groups_members_and_unknown_targets() -> None:
    cluster = obj("cl", "simple-cluster", **{"cluster-members": ["m1"]})
    objects = (
        cluster,
        obj("m1", "cluster-member"),
        obj("autre", "simple-gateway"),
        obj("g", "group", members=["u-g", "u-m1"]),
    )
    rules = (
        rule("membre", install_on=["m1"]),
        rule("groupe", install_on=["u-g"]),
        rule("ailleurs", install_on=["u-autre"]),
        rule("inconnue", install_on=["absente"]),
        rule("toutes", install_on=["Policy Targets"]),
    )
    targets = {"installation-targets": ["u-cl"]}
    result = parse(export(*rules, objects=objects, packages=[package("P", "Network", **targets)]))
    assert list(rules_of(result)) == ["membre", "groupe", "inconnue", "toutes"]
    assert "policy.install_on" in features(result)
    management = result.document.devices[-1].contexts[0]
    kept = [b for b in management.unparsed if b.vendor_extensions[cp.EXT_BLOCK] == cp.BLOCK_RULE]
    assert [json.loads(b.text)["rule"]["name"] for b in kept] == ["ailleurs"]


# --- Forme des fichiers ------------------------------------------------------------------------


def test_archive_with_pages_and_file_names() -> None:
    """Couches sans en-tête : rapprochées par le nom de leur fichier ; pages remises en ordre."""
    page = {"from": 2, "rulebase": [rule("r2"), rule("r1")], "name": "Applis", "uid": "l-Applis"}
    first = {"from": 1, "rulebase": [rule("r1")], "name": "Applis", "uid": "l-Applis"}
    files = {
        "x/index.json": {
            "policyPackages": [
                {
                    "packageName": "Standard",
                    "accessLayers": [{"name": "Network"}, {"name": "Applis"}],
                }
            ]
        },
        "x/Standard_Network-SMC.json": [rule("n1", source=["u-h"]), rule("n2")],
        "x/page2.json": page,
        "x/page1.json": first,
        "x/Standard_NAT.json": [nat_rule("t1", original_source="u-h")],
        "x/objects.json": [host("h", 9), obj("https", "service-tcp", port="443")],
        "x/index.html": "<html>",
    }
    data = archive({name: json.dumps(value).encode() for name, value in files.items()})
    result = parse(data, "export.tar.gz")
    context = first_context(result)
    assert [(b.name, [r.name for r in b.rules]) for b in context.rulebases] == [
        ("Network", ["n1", "n2"]),
        ("Applis", ["r1", "r2"]),
    ]
    assert [len(b.rules) for b in context.nat_rulebases] == [1]
    assert "archive.ignored" in features(result)


def test_missing_layer_is_blocking() -> None:
    value = export(rule("r1"), packages=[package("P", "Network", "Absente")])
    result = parse(value)
    issue = next(i for i in result.report.issues if i.feature == "policy.layer_missing")
    assert issue.severity is Severity.BLOCKING and "Absente" in issue.explanation


def test_layers_without_package_are_analyzed_separately() -> None:
    value = {"layers": [layer("A", rule("a1")), layer("B", rule("b1"))]}
    result = parse(value)
    assert [d.name for d in result.document.devices] == ["A", "B"]
    assert "policy.package" in features(result)


def test_layer_object_completes_its_rules() -> None:
    header = obj("Network", "access-layer", **{"implicit-cleanup-action": "accept"})
    header["uid"] = "l-Network"
    result = parse(export(rule("r1"), objects=(header,)))
    assert first_context(result).rulebases[0].implicit_action is Action.ALLOW


def test_unknown_documents_are_kept() -> None:
    value = export(rule("r1"))
    data = archive(
        {"policy.json": json.dumps(value).encode(), "divers.json": b'{"commentaire": "libre"}'}
    )
    result = parse(data)
    blocks = result.document.devices[-1].contexts[0].unparsed
    assert any("libre" in block.text for block in blocks)
    assert "import.note" in features(result)


def test_duplicate_and_missing_rule_identifiers() -> None:
    anonymous = rule("x")
    del anonymous["uid"]
    result = parse(export(rule("r1"), rule("r1"), rule("r1", action="Drop"), anonymous))
    rules = first_context(result).rulebases[0].rules
    assert [r.action for r in rules] == [Action.ALLOW, Action.DENY, Action.ALLOW]
    assert "import.note" in features(result)


def test_deep_structure_is_bounded() -> None:
    value: object = "fin"
    for _ in range(120):
        value = {"x": value}
    result = parse({**export(rule("r1")), "profond": value})
    assert any("trop profonde" in i.explanation for i in result.report.issues)


# --- Objets ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("item", "kind", "value"),
    [
        (host("o", 5), AddressKind.HOST, "192.0.2.5"),
        (
            obj("o", "network", **{"subnet4": "192.0.2.0", "subnet-mask": "255.255.255.0"}),
            AddressKind.NETWORK,
            "192.0.2.0/24",
        ),
        (
            obj(
                "o",
                "address-range",
                **{
                    "ipv6-address-first": "2001:db8::1",
                    "ipv6-address-last": "2001:db8::9",
                },
            ),
            AddressKind.RANGE,
            "2001:db8::1",
        ),
        (obj(".example.com", "dns-domain"), AddressKind.FQDN, "example.com"),
    ],
)
def test_simple_addresses(item: dict[str, object], kind: AddressKind, value: str) -> None:
    result = parse(export(rule("r1", source=[item["uid"]]), objects=(item,)))
    (address,) = first_context(result).addresses
    assert (address.kind, address.value) == (kind, value)


@pytest.mark.parametrize(
    "item",
    [
        obj("o", "host"),
        obj("o", "network", **{"subnet4": "192.0.2.1", "mask-length4": 24}),
        obj("o", "address-range", **{"ipv4-address-first": "192.0.2.9"}),
        obj("o", "wildcard", **{"ipv4-address": "192.0.2.0"}),
        obj("o", "group", members="illisible"),
        obj("o", "group-with-exclusion", include="u-absent", **{"except": "u-o"}),
        obj("o", "type-inconnu"),
    ],
)
def test_unreadable_addresses_are_opaque(item: dict[str, object]) -> None:
    result = parse(export(rule("r1", source=["u-o"]), objects=(item,)))
    (group,) = first_context(result).address_groups
    assert group.dynamic_filter is not None


def test_exclusion_is_computed_exactly() -> None:
    objects = (
        obj("lan", "network", **{"subnet4": "192.0.2.0", "mask-length4": 24}),
        obj("adm", "network", **{"subnet4": "192.0.2.0", "mask-length4": 25}),
        obj("reste", "group-with-exclusion", include="u-lan", **{"except": "u-adm"}),
        obj("dyn", "dynamic-object"),
        obj("flou", "group-with-exclusion", include="u-lan", **{"except": "u-dyn"}),
    )
    result = parse(export(rule("r1", source=["u-reste"], destination=["u-flou"]), objects=objects))
    context = first_context(result)
    ranges = {(a.value, a.value_end) for a in context.addresses if a.kind is AddressKind.RANGE}
    assert ranges == {("192.0.2.128", "192.0.2.255")}
    assert next(g for g in context.address_groups if g.name == "flou").dynamic_filter


def test_group_cycles_are_cut() -> None:
    objects = (obj("a", "group", members=["u-b"]), obj("b", "group", members=["u-a"]))
    result = parse(export(rule("r1", source=["u-a"]), objects=objects))
    assert "group.cycle" in features(result)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"port": "443"}, [(443, 443)]),
        ({"port": "8000-8010"}, [(8000, 8010)]),
        ({"port": ">1023"}, [(1024, 65535)]),
        ({"port": "<1024"}, [(0, 1023)]),
        ({}, []),
    ],
)
def test_ports(fields: dict[str, str], expected: list[tuple[int, int]]) -> None:
    result = parse(
        export(rule("r1", service=["u-s"]), objects=(obj("s", "service-tcp", **fields),))
    )
    services = [s for s in first_context(result).services if s.name == "s"]
    ports = [(p.start, p.end) for s in services for p in s.destination_ports]
    assert ports == expected or (not fields and not services)


@pytest.mark.parametrize("port", ["99999", "20-10", "abc", ">65535", "<0"])
def test_invalid_ports_make_the_service_opaque(port: str) -> None:
    result = parse(
        export(rule("r1", service=["u-s"]), objects=(obj("s", "service-udp", port=port),))
    )
    assert "service.opaque" in features(result)
    assert rules_of(result)["r1"].vendor_extensions[cp.EXT_APPROXIMATED] == ["service"]


def test_service_cycle_and_missing_service() -> None:
    objects = (obj("a", "service-group", members=["u-a", "u-https"]),)
    result = parse(export(rule("r1", service=["u-a", "absent"]), objects=objects))
    assert {"group.cycle", "service.unresolved"} <= features(result)


def test_name_used_as_address_and_service() -> None:
    result = parse(export(rule("r1", source=["fantome"], service=["fantome"])))
    context = first_context(result)
    found = context.rulebases[0].rules[0]
    assert names(context, found.sources) == names(context, found.services) == ["fantome"]
    result = parse(export(rule("r1", service=["fantome"]), rule("r2", source=["fantome"])))
    assert names(first_context(result), rules_of(result)["r2"].sources) == ["fantome"]


# --- Colonnes ----------------------------------------------------------------------------------


def test_columns_by_kind() -> None:
    objects = (
        obj("Z", "security-zone"),
        obj("role", "access-role", users=["alice"]),
        obj("app", "application-site"),
        host("h", 1),
    )
    result = parse(
        export(
            rule("zone", source=["u-Z"], destination=["u-Z", "u-h"]),
            rule("role", source=["u-role"]),
            rule("application", service=["u-app"]),
            rule("melange", service=["u-app", "u-https"]),
            rule("service-app", service=[{"name": "https", "uid": "u-https"}], source="Any"),
            objects=objects,
        )
    )
    context, rules = first_context(result), rules_of(result)
    assert names(context, rules["zone"].source_zones) == ["Z"]
    assert names(context, rules["zone"].destinations) == ["Z", "h"]
    assert names(context, rules["role"].users) == ["role"]
    assert names(context, rules["application"].applications) == ["app"]
    assert rules["application"].vendor_extensions[cp.EXT_APPROXIMATED] == ["application-services"]
    assert rules["melange"].vendor_extensions[cp.EXT_APPROXIMATED] == ["service"]
    assert names(context, rules["service-app"].services) == ["https"]


def test_actions_and_tracks() -> None:
    result = parse(
        export(
            rule("ask", action="Ask"),
            rule("bizarre", action="Teleport"),
            rule("muet", track="None"),
            rule("objet", track={"uid": "t", "name": "Log", "type": "Track"}, action="Reject"),
            rule("sans", track=None),
        )
    )
    rules = rules_of(result)
    assert rules["ask"].action is Action.ALLOW
    assert rules["bizarre"].action is Action.DENY and "policy.action" in features(result)
    assert rules["objet"].action is Action.REJECT
    logged = {name for name, item in rules.items() if item.log.at_end}
    assert logged == {"ask", "bizarre", "objet"}


def test_unsupported_criteria_are_reported() -> None:
    objects = (host("h", 1), obj("t", "time", **{"start-now": True, "end-never": True}))
    result = parse(
        export(
            rule("temps", time=["u-h"]),
            rule("negation", source=["Any"], source_negate=True),
            rule("contenu", content=["u-type"], time=["u-t"]),
            objects=objects,
        )
    )
    rules = rules_of(result)
    assert rules["temps"].vendor_extensions[cp.EXT_APPROXIMATED] == ["time"]
    assert rules["negation"].vendor_extensions[cp.EXT_APPROXIMATED] == ["source-negate"]
    assert rules["contenu"].schedule_id is not None
    assert {"policy.approximated", "policy.restriction"} <= features(result)


# --- Couches en ligne --------------------------------------------------------------------------


def _inline(parent: dict[str, object], *children: dict[str, object], **options: object) -> object:
    """Règle parente « Apply Layer » suivie d'une règle finale, et sa couche en ligne."""
    first = rule("parent", action="Apply Layer", inline_layer="l-Inline", **parent)
    objects = (
        obj("lan", "network", **{"subnet4": "192.0.2.0", "mask-length4": 24}),
        obj("a", "address-range", **_range(0, 20)),
        obj("b", "address-range", **_range(10, 30)),
        host("h", 200),
        obj("fqdn", "dns-domain"),
        obj("Z1", "security-zone"),
        obj("Z2", "security-zone"),
        obj("r1", "access-role"),
        obj("r2", "access-role"),
        obj("t1", "time", **{"start-now": True, "end-never": True}),
        obj("t2", "time", **{"start-now": True, "end-never": True}),
        obj("ping", "service-icmp", **{"icmp-type": 8, "icmp-code": 0}),
        obj("icmp", "service-icmp"),
        obj("ping-tout", "service-icmp", **{"icmp-type": 8}),
        obj("bas", "service-tcp", port="1-100", **{"source-port": "1000-2000"}),
        obj("haut", "service-tcp", port="50-200", **{"source-port": "1500-3000"}),
        obj("flou", "service-tcp", port="?"),
    )
    value = export(first, rule("fin", action="Drop"), objects=objects)
    value["layers"].append(layer("Inline", *children, **options))
    return value


def _range(first: int, last: int) -> dict[str, str]:
    return {
        "ipv4-address-first": f"192.0.2.{first}",
        "ipv4-address-last": f"192.0.2.{last}",
    }


def test_inline_layer_replaces_its_parent() -> None:
    result = parse(
        _inline(
            {"source": ["u-lan"], "service": ["u-web"]},
            rule("hote", source=["u-h"], service=["u-https"]),
            rule("large", service=["u-web"]),
        )
    )
    context, rules = first_context(result), rules_of(result)
    assert list(rules) == ["hote", "large", "parent — action implicite", "fin"]
    assert names(context, rules["hote"].sources) == ["h"]
    assert names(context, rules["large"].sources) == ["lan"]
    cleanup = rules["parent — action implicite"]
    assert cleanup.action is Action.DENY
    assert names(context, cleanup.services) == ["web"]


def test_inline_cleanup_rule_and_accept_default() -> None:
    explicit = parse(_inline({"source": ["u-lan"]}, rule("nettoyage", action="Drop")))
    assert list(rules_of(explicit)) == ["nettoyage", "fin"]
    disabled = parse(
        _inline(
            {"source": ["u-lan"], "enabled": False},
            rule("nettoyage", enabled=False),
            **{"implicit-cleanup-action": "accept"},
        )
    )
    cleanup = rules_of(disabled)["parent — action implicite"]
    assert cleanup.action is Action.ALLOW and not cleanup.enabled


@pytest.mark.parametrize(
    ("parent", "child", "notes", "enabled"),
    [
        ({"source": ["u-a"]}, {"source": ["u-b"]}, None, True),
        ({"source": ["u-a"]}, {"source": ["u-h"]}, None, False),
        ({"source": ["u-a"]}, {"source": ["u-fqdn"]}, ["intersection"], True),
        ({"source": ["u-lan"], "source-negate": True}, {"source": ["u-a"]}, ["negate"], True),
        ({"source": ["u-Z1"]}, {"source": ["u-Z2"]}, None, False),
        ({"source": ["u-r1"]}, {"source": ["u-r2"]}, ["intersection"], True),
        ({"time": ["u-t1"]}, {"time": ["u-t2"]}, ["time"], True),
        ({"service": ["u-bas"]}, {"service": ["u-haut"]}, None, True),
        ({"service": ["u-http"]}, {"service": ["u-https"]}, None, False),
        ({"service": ["u-ping", "u-http"]}, {"service": ["u-icmp", "u-https"]}, None, True),
        ({"service": ["u-ping-tout", "u-http"]}, {"service": ["u-icmp"]}, None, True),
        (
            {"service": ["u-flou"]},
            {"service": ["u-http"]},
            ["intersection", "service"],
            True,
        ),
    ],
)
def test_inline_intersections(
    parent: dict[str, object], child: dict[str, object], notes: list[str] | None, enabled: bool
) -> None:
    found = rules_of(parse(_inline(parent, rule("enfant", **child))))["enfant"]
    assert found.vendor_extensions.get(cp.EXT_APPROXIMATED) == notes
    assert found.enabled is enabled


def test_partial_overlap_values() -> None:
    result = parse(
        _inline(
            {"source": ["u-a"], "service": ["u-bas"]},
            rule("enfant", source=["u-b"], service=["u-haut"]),
        )
    )
    context = first_context(result)
    implicit = [a for a in context.addresses if a.vendor_extensions.get(cp.EXT_IMPLICIT)]
    assert [(a.value, a.value_end) for a in implicit] == [("192.0.2.10", "192.0.2.20")]
    service = next(s for s in context.services if s.vendor_extensions.get(cp.EXT_IMPLICIT))
    assert [(p.start, p.end) for p in service.destination_ports] == [(50, 100)]
    assert [(p.start, p.end) for p in service.source_ports] == [(1500, 2000)]


def test_missing_and_circular_inline_layers() -> None:
    missing = rule("parent", action="Apply Layer", inline_layer={"name": "Absente"})
    result = parse(export(missing))
    assert "policy.inline_layer" in features(result)
    assert rules_of(result)["parent"].action is Action.DENY
    loop = rule("boucle", action="Apply Layer", inline_layer={"name": "Network"})
    assert "policy.inline_layer" in features(
        parse(export(loop, packages=[package("P", "Network")]))
    )


def test_flattened_policy_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy, "MAX_RULES", 2)
    with pytest.raises(ValidationError, match="politique trop étendue"):
        parse(export(*(rule(f"r{i}") for i in range(5))))


def test_ordered_layers_are_marked() -> None:
    value = export(rule("r1"), packages=[package("P", "Network", "Applis")])
    value["layers"].append(layer("Applis", rule("a1")))
    result = parse(value)
    marks = [b.vendor_extensions.get(cp.EXT_COMPLEMENTARY) for b in first_context(result).rulebases]
    assert marks == [None, True]
    assert "policy.ordered_layers" in features(result)


# --- NAT ---------------------------------------------------------------------------------------


def test_nat_types_and_attachment() -> None:
    rules = [
        nat_rule("sortie", method="hide", original_source="u-h", translated_source="u-h2"),
        nat_rule("entree", original_destination="u-h", translated_destination="u-h2"),
        nat_rule("un", original_source="u-h", translated_source="u-h2"),
        nat_rule("port", translated_service="u-https", original_service="u-http"),
    ]
    value = export(
        rule("r1"),
        objects=(host("h", 1), host("h2", 2)),
        packages=[package("P", "Network"), package("Q", "Network")],
        nat=[
            {"uid": "n1", "rulebase": rules, "package": "P"},
            {"uid": "n2", "rulebase": [nat_rule("perdue")]},
        ],
    )
    result = parse(value)
    devices = {d.name: d.contexts[0] for d in result.document.devices}
    (base,) = devices["P"].nat_rulebases
    assert [r.nat_type for r in base.rules] == [
        NatType.DYNAMIC,
        NatType.DESTINATION,
        NatType.STATIC,
        NatType.STATIC,
    ]
    assert base.rules[3].translated_service_id is not None
    assert not devices["Q"].nat_rulebases
    blocks = result.document.devices[-1].contexts[0].unparsed
    assert [b.vendor_extensions[cp.EXT_BLOCK] for b in blocks] == [cp.BLOCK_NAT]


# --- Usage des objets --------------------------------------------------------------------------


def test_only_uncited_objects_are_unmarked() -> None:
    """Un objet cité par « Install On », une passerelle ou une règle parente reste « utilisé »."""
    context = device_named(
        parse(MANAGEMENT).document, "Serveur de management Check Point"
    ).contexts[0]
    unmarked = {
        element.name
        for element in (*context.addresses, *context.address_groups)
        if not element.vendor_extensions.get(cp.EXT_REFERENCED)
    }
    assert unmarked == {"srv-ancien"}


def test_secrets_never_reach_the_nir() -> None:
    assert b"NotARealSicPassword" in MANAGEMENT
    assert "NotARealSicPassword" not in parse(MANAGEMENT).document.model_dump_json()
