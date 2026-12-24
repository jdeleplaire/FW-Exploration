"""Parseur des exports FMC (JSON de l'API REST)."""

import copy
import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.core.errors import FwauditError, ValidationError
from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import Action, AddressSpace, NatType
from fwaudit.model.report import Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.vendors import cisco
from tests.unit.parsers.checkpoint.helpers import archive

from .helpers import (
    FIXTURES,
    Json,
    context,
    features,
    names,
    nat_rules,
    parse_fmc,
    render,
    rules,
)

EXPORT: list[Json] = json.loads((FIXTURES / "fmc_export.json").read_bytes())


def policy(uid: str = "p1", action: str = "BLOCK", **fields: Any) -> Json:
    return {
        "id": uid,
        "type": "AccessPolicy",
        "name": f"politique {uid}",
        "defaultAction": {"type": "AccessPolicyDefaultAction", "id": f"d-{uid}", "action": action},
        **fields,
    }


def rule(uid: str, owner: str = "p1", **fields: Any) -> Json:
    metadata = {"accessPolicy": {"id": owner, "type": "AccessPolicy", "name": owner}}
    base = {"id": uid, "type": "AccessRule", "name": uid, "action": "ALLOW", "enabled": True}
    return {**base, "metadata": metadata, **fields}


def obj(name: str, kind: str, **fields: Any) -> Json:
    return {"id": f"u-{name}", "name": name, "type": kind, **fields}


def refs(*items: Json) -> Json:
    return {"objects": [{key: item[key] for key in ("id", "name", "type")} for item in items]}


# --- Détection et chargement ----------------------------------------------------------------------


def test_detection_alone_and_in_an_archive() -> None:
    data = (FIXTURES / "fmc_export.json").read_bytes()
    assert detect_parser(data).name == "cisco.fmc"
    assert detect_parser(archive({"regles.json": data})).name == "cisco.fmc"
    # Une archive Check Point, ou illisible, revient à l'autre parseur.
    assert detect_parser(archive({"a.json": b"{}"})).name == "checkpoint.management"
    assert detect_parser(b"\x1f\x8b abime").name == "checkpoint.management"


def test_export_without_policy_is_refused() -> None:
    with pytest.raises(ValidationError, match="aucune politique"):
        parse_fmc([{"id": "x", "type": "FTDNatPolicy", "name": "nat"}])


def test_archive_with_other_files() -> None:
    result = parse_fmc(archive({"p.json": json.dumps(policy()).encode(), "lisez-moi.txt": b"x"}))
    assert "archive.ignored" in features(result)


def test_secrets_never_reach_the_nir() -> None:
    assert "NotAReal" not in parse_fmc(EXPORT).document.model_dump_json()


# --- Politique effective --------------------------------------------------------------------------


def test_one_device_per_firewall_of_the_pair() -> None:
    document = parse_fmc(EXPORT).document
    assert [d.name for d in document.devices] == ["ftd-agence-1", "ftd-agence-2"]
    assert document.devices[0].os_version == "7.4.1"


def test_inherited_policy_order() -> None:
    """Obligatoires du parent puis de l'enfant, par défaut de l'enfant puis du parent."""
    result = parse_fmc(EXPORT)
    ctx = context(result)
    base = ctx.rulebases[0]
    assert [r.name for r in base.rules] == [
        "Bloquer SMB",
        "Publication web",
        "Navigation",
        "Réseaux sociaux",
        "Télémaintenance",
        "DNS",
        "Ancienne règle",
        "Refus final journalisé",
    ]
    assert (base.implicit_action, base.implicit_log) == (Action.DENY, True)  # action du parent
    assert base.vendor_extensions[cisco.EXT_POLICY] == "Socle groupe > Agence"
    assert [b.name for b in ctx.unparsed] == ["règle Surveillance", "PhysicalInterface"]


def test_rule_criteria() -> None:
    result = parse_fmc(EXPORT)
    ctx = context(result)
    found = rules(ctx)
    smb = found["Bloquer SMB"]
    assert (smb.action, smb.comment) == (Action.REJECT, "Consigne du groupe")
    web = found["Navigation"]
    assert names(ctx, web.applications) == ["HTTP", "HTTPS"]
    assert names(ctx, web.source_zones) == ["INSIDE"]
    assert web.address_space is AddressSpace.POST_NAT
    assert {p.profile_type for p in ctx.security_profiles} == {"intrusion", "file"}
    remote = found["Télémaintenance"]
    assert names(ctx, remote.services) == ["tcp/src:1024-65535/443", "tcp/src:1024-65535/22"]
    assert remote.vendor_extensions[cisco.EXT_APPROXIMATED] == [
        "ports source et destination de protocoles différents"
    ]
    assert names(ctx, remote.users) == ["exploitants"]
    assert ctx.user_groups[0].identity_source == "annuaire"
    assert ctx.schedules[0].end is not None
    social = found["Réseaux sociaux"]
    assert social.vendor_extensions[cisco.EXT_APPROXIMATED] == [
        "URL ou catégories d'URL",
        "filtre d'applications",
    ]
    old = ContextIndex(ctx).resolve_addresses(found["Ancienne règle"].destinations)
    assert old.opaque
    assert {
        "fmc.monitor_rule",
        "fmc.interactive_block",
        "fmc.unmodeled_criteria",
        "fmc.overrides",
        "fmc.device_configuration",
    } <= features(result)


def test_nat_policy() -> None:
    ctx = context(parse_fmc(EXPORT))
    assert [b.name for b in ctx.nat_rulebases] == ["NAT manuel", "NAT objet", "NAT after-auto"]
    found = nat_rules(ctx)
    assert found["manuel #1"].nat_type is NatType.BIDIRECTIONAL
    assert names(ctx, found["objet #1"].translated_service_id) == "tcp/src:8443"
    assert found["after-auto #1"].translated_source_id is None  # adresse de l'interface


def test_inheritance_settings_and_missing_parent() -> None:
    setting = {
        "id": "p1",
        "type": "AccessPolicyInheritanceSetting",
        "basePolicy": {"id": "parent", "type": "AccessPolicy", "name": "Parent"},
        "links": {"self": "/api/policy/accesspolicies/p1/inheritancesettings/p1"},
    }
    documents = [policy(action="INHERIT_FROM_PARENT", rules={"refType": "list"})]
    result = parse_fmc([*documents, {**setting, "id": "reglage"}])
    assert {"fmc.default_action", "fmc.missing_parent"} <= features(result)
    complete = parse_fmc(
        [*documents, policy("parent", "TRUST"), {**setting, "id": "reglage"}, rule("r", "parent")]
    )
    device = complete.document.devices[0]
    assert len(complete.document.devices) == 1  # la politique parente n'est pas un pare-feu
    assert device.contexts[0].rulebases[0].implicit_action is Action.ALLOW
    assert list(rules(device.contexts[0])) == ["r"]


def test_policy_only_cited_is_blocking() -> None:
    """Un pare-feu dont la politique n'est pas dans l'export ne disparaît pas en silence."""
    cited = {"id": "absente", "type": "AccessPolicy", "name": "Absente"}
    result = parse_fmc([policy(), obj("fw", "Device", accessPolicy=cited)])
    assert [d.name for d in result.document.devices] == ["politique p1"]
    (issue,) = [i for i in result.report.issues if i.feature == "fmc.missing_policy"]
    assert issue.severity is Severity.BLOCKING and "Absente" in issue.explanation


def test_nat_policy_without_rules_is_reported() -> None:
    result = parse_fmc([policy(), {"id": "np", "type": "FTDNatPolicy", "name": "nat"}])
    assert {"fmc.nat_rules", "fmc.empty_policy"} <= features(result)


def test_inheritance_loop_is_cut() -> None:
    first = policy("a", metadata={"parentPolicy": {"id": "b"}})
    second = policy("b", metadata={"parentPolicy": {"id": "a"}})
    other = policy("c", metadata={"parentPolicy": {"id": "a"}})
    assert len(parse_fmc([first, second, other]).document.devices) == 1


def test_owner_from_the_address_of_the_answer() -> None:
    """Sans métadonnées, l'URL de la réponse rattache une règle à sa politique."""
    answer = {
        "links": {"self": "/api/policy/accesspolicies/p2/accessrules?offset=0"},
        "items": [rule("r1", metadata={}), rule("r2", metadata={})],
        "paging": {"offset": 0, "limit": 2, "count": 5},
    }
    result = parse_fmc([policy("p1"), policy("p2"), answer])
    found = {d.name: list(rules(d.contexts[0])) for d in result.document.devices}
    assert found == {"politique p1": [], "politique p2": ["r1", "r2"]}
    blocking = {i.feature for i in result.report.issues if i.severity is Severity.BLOCKING}
    assert blocking == {"fmc.pagination"}


def test_rules_without_owner() -> None:
    alone = parse_fmc([rule("r1", metadata={})])
    assert list(rules(context(alone))) == ["r1"]
    assert "fmc.default_action" in features(alone)
    ambiguous = parse_fmc([policy("p1"), policy("p2"), rule("r1", metadata={})])
    assert "fmc.orphan_rules" in features(ambiguous)


def test_unexpanded_rule_is_blocking() -> None:
    result = parse_fmc([policy(), {"id": "r", "type": "AccessRule", "name": "r"}])
    assert not rules(context(result))
    assert "fmc.unreadable_rule" in features(result)


def test_device_groups_and_duplicate_names() -> None:
    fleet = [
        obj("fw", "Device", accessPolicy={"id": "p1"}),
        {"id": "autre", "name": "fw", "type": "Device"},
        obj("groupe", "DeviceGroup", members=[{"id": "autre", "type": "Device", "name": "fw"}]),
        {
            "id": "affectation",
            "type": "PolicyAssignment",
            "policy": {"id": "p1", "type": "AccessPolicy"},
            "targets": [{"id": "u-groupe", "type": "DeviceGroup", "name": "groupe"}],
        },
    ]
    result = parse_fmc([policy(), *fleet])
    assert [d.name for d in result.document.devices] == ["fw", "fw (2)"]


# --- Objets ---------------------------------------------------------------------------------------


def _one_rule(*objects: Json, **fields: Any) -> Any:
    result = parse_fmc([policy(), *objects, rule("r", **fields)])
    ctx = context(result)
    return result, ctx, rules(ctx)["r"]


@pytest.mark.parametrize(
    "item",
    [
        obj("x", "Host", value="surprise"),
        obj("x", "Range", value="192.0.2.9-192.0.2"),
        obj("x", "NetworkGroup", objects=[]),
        obj("x", "NetworkGroup", objects=[{"id": "u-x", "name": "x", "type": "NetworkGroup"}]),
        obj("x", "DynamicObject"),
    ],
)
def test_unknown_addresses_are_opaque(item: Json) -> None:
    result, ctx, found = _one_rule(item, destinationNetworks=refs(item))
    assert ContextIndex(ctx).resolve_addresses(found.destinations).opaque
    assert "object.unresolved" in features(result)


def test_predefined_networks_and_literals() -> None:
    items = [obj(name, "Network") for name in ("any", "any-ipv4", "any-ipv6")]
    _, ctx, found = _one_rule(sourceNetworks=refs(*items))
    assert [a.name for a in ctx.addresses] == ["any", "any-ipv4", "any-ipv6"]
    literals = {"literals": [{"type": "Host", "value": "x"}, {"type": "Network"}, {"value": "::1"}]}
    _, ctx, found = _one_rule(sourceNetworks=literals)
    assert names(ctx, found.sources) == ["x", "valeur vide", "::1"]


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        (obj("x", "ProtocolPortObject", protocol="TCP", port="80-90"), ["x"]),
        (obj("x", "ProtocolPortObject", protocol="ICMPV6"), ["x"]),
        (obj("x", "ICMPV6Object", icmpType="128"), ["x"]),
        (obj("x", "ICMPV4Object", icmpType="Any"), ["x"]),
        (obj("x", "AnyProtocolPortObject"), "any"),
        (obj("x", "ProtocolPortObject", protocol="All"), "any"),
    ],
)
def test_services(item: Json, expected: object) -> None:
    _, ctx, found = _one_rule(item, destinationPorts=refs(item))
    assert names(ctx, found.services) == expected
    group = obj("g", "PortObjectGroup", objects=[item])
    _, ctx, found = _one_rule(item, group, destinationPorts=refs(group))
    assert names(ctx, found.services) == (["g"] if expected != "any" else "any")


@pytest.mark.parametrize(
    "item",
    [
        obj("x", "ProtocolPortObject"),
        obj("x", "ProtocolPortObject", protocol="TCP", port="90-80"),
        obj("x", "PortObjectGroup", objects=[]),
        obj(
            "x", "PortObjectGroup", objects=[{"id": "u-x", "name": "x", "type": "PortObjectGroup"}]
        ),
    ],
)
def test_unknown_services_make_the_rule_approximate(item: Json) -> None:
    """La règle reste dans la politique, mais l'audit ne conclut rien de ses services."""
    _, _, found = _one_rule(item, destinationPorts=refs(item))
    notes = found.vendor_extensions[cisco.EXT_APPROXIMATED]
    assert len(notes) == 1 and "« x »" in notes[0]
    assert found.services != "any"


def test_source_ports() -> None:
    literal = {"literals": [{"type": "PortLiteral", "protocol": "6", "port": "1024-65535"}]}
    _, ctx, found = _one_rule(sourcePorts=literal)
    assert names(ctx, found.services) == ["tcp/src:1024-65535"]
    udp = {"literals": [{"type": "PortLiteral", "protocol": "17", "port": "53"}]}
    _, ctx, found = _one_rule(sourcePorts=literal, destinationPorts=udp)
    assert cisco.EXT_APPROXIMATED in found.vendor_extensions
    bad = {"literals": [{"type": "PortLiteral", "protocol": "x"}]}
    _, ctx, found = _one_rule(destinationPorts=bad)
    assert cisco.EXT_APPROXIMATED in found.vendor_extensions


def test_schedules() -> None:
    first = obj("a", "TimeRange", recurrenceList=[{"recurrenceType": "DAILY_INTERVAL"}])
    second = obj("b", "TimeRange")
    _, ctx, found = _one_rule(first, timeRangeObjects=[*refs(first, second)["objects"]])
    assert found.vendor_extensions[cisco.EXT_APPROXIMATED] == ["plusieurs plages horaires"]
    assert "DAILY_INTERVAL" in (ctx.schedules[0].recurrence or "")
    assert ctx.schedules[1].recurrence == "définition absente de l'export"


def test_nat_edge_cases() -> None:
    host = obj("h", "Host", value="192.0.2.5")
    any_port = obj("tout", "AnyProtocolPortObject")
    reference = refs(host)["objects"][0]
    nat = [
        {"id": "n0", "type": "FTDAutoNatRule", "natType": "STATIC"},
        {
            "id": "n1",
            "type": "FTDAutoNatRule",
            "natType": "DYNAMIC",
            "originalNetwork": reference,
            "patOptions": {"patPoolAddress": reference},
        },
        {
            "id": "n2",
            "type": "FTDManualNatRule",
            "natType": "STATIC",
            "unidirectional": True,
            "interfaceInOriginalDestination": True,
            "originalDestinationPort": refs(any_port)["objects"][0],
            "translatedDestination": reference,
            "section": "AFTER_AUTO",
        },
        {
            "id": "n3",
            "type": "FTDManualNatRule",
            "originalSourcePort": {"id": "absent", "type": "ProtocolPortObject", "name": "absent"},
        },
    ]
    policies = [policy(), {"id": "np", "type": "FTDNatPolicy", "name": "nat"}]
    result = parse_fmc([*policies, host, any_port, *nat])
    ctx = context(result)
    found = nat_rules(ctx)
    assert names(ctx, found["objet #2"].translated_source_id) == "h"
    assert found["after-auto #1"].nat_type is NatType.STATIC
    assert found["after-auto #1"].original_services == "any"
    assert len([b for b in ctx.unparsed if b.name.startswith("NAT")]) == 2


# --- Export et robustesse -------------------------------------------------------------------------


def test_no_native_export() -> None:
    with pytest.raises(ValidationError, match="FMC"):
        render(parse_fmc(EXPORT).document)


def _paths(value: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    items: Any = value.items() if isinstance(value, dict) else enumerate(value)
    found = []
    for key, child in items:
        found.append((*path, key))
        if isinstance(child, dict | list):
            found.extend(_paths(child, (*path, key)))
    return found


PATHS = _paths(EXPORT)
_VALUES = st.sampled_from(
    [None, "", 0, -1, True, [], {}, "any", "1-2", [[]], 1.5, "::/0", {"id": 1}]
)


@given(changes=st.lists(st.tuples(st.sampled_from(PATHS), _VALUES), min_size=1, max_size=4))
def test_altered_exports_never_crash(changes: list[tuple[tuple[Any, ...], Any]]) -> None:
    value: Any = copy.deepcopy(EXPORT)
    for path, replacement in changes:
        target = value
        try:
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = copy.deepcopy(replacement)
        except KeyError, IndexError, TypeError:
            continue
    try:
        parse_fmc(value)
    except FwauditError as error:
        assert "incohérent" not in str(error)
