"""Renderer ASA : aller-retour, documents modifiés et documents d'autres constructeurs."""

import ipaddress
import random
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings

from fwaudit.core.errors import ValidationError
from fwaudit.model.addresses import AddressSet
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressKind, PortRange
from fwaudit.model.policy import Action, Context, LogSetting, MatchScope, NatType, SecurityRule
from fwaudit.model.report import Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.registry import RENDERERS, get_renderer
from fwaudit.vendors import cisco
from tests.unit.model.strategies import META, documents
from tests.unit.parsers.cisco.helpers import (
    BASE,
    FIXTURES,
    ace,
    context,
    features,
    fixture,
    names,
    nat_rules,
    parse,
    render,
    request,
    rules,
    with_context,
)
from tests.unit.renderers.test_paloalto_renderer import foreign_document

VENDORS = FIXTURES.parent
FOREIGN = sorted(
    path
    for name in ("paloalto", "fortinet", "checkpoint", "panorama", "juniper")
    for path in (VENDORS / name).iterdir()
    if path.is_file()
)
EXPORT = FIXTURES / "fmc_export.json"
TEXTS = [FIXTURES / name for name in ("asa.txt", "ftd.txt", "multi_context.txt")]


def _load(path: Path) -> NirDocument:
    data = path.read_bytes()
    return detect_parser(data).parse(request(data, path.name)).document


def _again(document: NirDocument) -> Context:
    """Contexte relu après rendu ; un second rendu doit être identique."""
    text = render(document).text
    result = parse(text)
    assert render(result.document).text == text
    return context(result)


# --- Aller-retour ---------------------------------------------------------------------------------


@pytest.mark.parametrize("path", TEXTS, ids=lambda p: p.stem)
def test_round_trip(path: Path) -> None:
    first = _load(path)
    text = render(first).text
    second = parse(text).document
    assert nir_equivalent(first, second)
    assert render(second).text == text


@pytest.mark.parametrize("path", TEXTS, ids=lambda p: p.stem)
def test_unchanged_lines_are_rewritten_as_they_were(path: Path) -> None:
    """Hors secrets, chaque commande d'origine se retrouve, dans le même ordre."""

    def commands(text: str) -> list[str]:
        lines = (line.rstrip() for line in text.splitlines())
        ignored = ("!", ":", ">", "Cryptochecksum", "fw-siege#")
        kept = [x for x in lines if x.strip(" !") and not x.startswith(ignored)]
        return [x for x in kept if "NotAReal" not in x and "FWAUDIT-SECRET-REF" not in x]

    assert commands(render(_load(path)).text) == commands(path.read_text("utf-8"))


def _mutated(lines: list[str], source: random.Random) -> str:
    vocabulary = ["any", "host", "192.0.2.5", "0", "eq", "object", "web", "inside", "tcp", "range"]
    changed = list(lines)
    for _ in range(source.randint(1, 4)):
        index = source.randrange(len(changed))
        operation = source.randrange(4)
        if operation == 0:
            del changed[index]
        elif operation == 1:
            changed.insert(index, source.choice(lines))
        else:
            words = changed[index].split(" ")
            position = source.randrange(len(words))
            words[position : position + (operation == 2)] = [source.choice(vocabulary)]
            changed[index] = " ".join(words)
    return "\n".join(changed)


@pytest.mark.parametrize("path", TEXTS, ids=lambda p: p.stem)
def test_altered_configurations_round_trip(path: Path) -> None:
    """Quelle que soit la configuration, ce qui a été compris survit à l'aller-retour."""
    lines = path.read_text("utf-8").split("\n")
    for seed in range(60):
        first = parse(_mutated(lines, random.Random(seed))).document  # noqa: S311 - reproductible
        text = render(first).text
        second = parse(text).document
        assert nir_equivalent(first, second), seed
        assert render(second).text == text, seed


def test_native_reports() -> None:
    assert features(render(fixture("asa.txt").document)) == {"secret.marker"}
    assert "ftd.read_only" in features(render(fixture("ftd.txt").document))
    empty = fixture("asa.txt").document.model_copy(update={"devices": ()})
    with pytest.raises(ValidationError, match="sans équipement"):
        render(empty)


# --- Documents modifiés ---------------------------------------------------------------------------


def _with_rules(document: NirDocument, position: int, *found: SecurityRule) -> NirDocument:
    ctx = document.devices[0].contexts[0]
    bases = list(ctx.rulebases)
    bases[position] = bases[position].model_copy(update={"rules": found})
    return with_context(document, rulebases=tuple(bases))


def test_modified_rule_is_the_only_one_regenerated() -> None:
    document = fixture("asa.txt").document
    ctx = context(fixture("asa.txt"))
    base = ctx.rulebases[1]
    first, second, *rest = base.rules
    changed = second.model_copy(update={"action": Action.REJECT, "comment": "Coupé"})
    text = render(_with_rules(document, 1, first, changed, *rest)).text
    assert "access-list inside_in remark Coupé\naccess-list inside_in extended deny " in text
    # L'entrée illisible garde sa place, entre ses voisines.
    lines = [line for line in text.splitlines() if line.startswith("access-list inside_in")]
    unreadable = next(i for i, line in enumerate(lines) if "inconnu" in line)
    assert "object-group-user" in lines[unreadable - 1]
    assert lines[unreadable + 1].endswith("permit ip any any")
    again = _again(_with_rules(document, 1, first, changed, *rest))
    assert again.rulebases[1].rules[1].action is Action.DENY
    assert again.rulebases[1].rules[1].comment == "Coupé"


def test_new_and_reordered_rules() -> None:
    document = fixture("asa.txt").document
    base = document.devices[0].contexts[0].rulebases[0]
    new = base.rules[0].model_copy(
        update={
            "id": base.rules[0].id[:-4] + "ffff",
            "name": "ajoutée",
            "comment": None,
            "vendor_extensions": {},
            "log": LogSetting(),
            "enabled": False,
        }
    )
    again = _again(_with_rules(document, 0, base.rules[1], new, base.rules[0], base.rules[2]))
    found = again.rulebases[0].rules
    assert [r.comment for r in found] == [None, "ajoutée", "Publication du site web", None]
    assert [r.enabled for r in found] == [True, False, True, True]


def test_shared_access_list_is_split_when_one_interface_changes() -> None:
    document = fixture("multi_context.txt").document
    device = document.devices[0]
    ctx = device.contexts[2]
    changed = ctx.rulebases[1].model_copy(update={"rules": ctx.rulebases[1].rules[1:]})
    ctx = ctx.model_copy(update={"rulebases": (ctx.rulebases[0], changed, ctx.rulebases[2])})
    device = device.model_copy(update={"contexts": (*device.contexts[:2], ctx)})
    text = render(document.model_copy(update={"devices": (device,)})).text
    again = context(parse(text), 2)
    assert [len(b.rules) for b in again.rulebases] == [2, 1, 2]
    assert len({b.vendor_extensions[cisco.EXT_ACL] for b in again.rulebases}) == 2


def test_modified_objects_and_interfaces() -> None:
    document = fixture("asa.txt").document
    ctx = document.devices[0].contexts[0]
    addresses = tuple(
        a.model_copy(update={"value": "192.0.2.140", "comment": "Déplacé"})
        if a.name == "srv-web"
        else a
        for a in ctx.addresses
    )
    interfaces = (
        ctx.interfaces[0].model_copy(update={"comment": "Fibre", "enabled": False}),
        *ctx.interfaces[1:],
    )
    services = tuple(
        s.model_copy(
            update={"destination_ports": (PortRange(start=1, end=2), PortRange(start=9, end=9))}
        )
        if s.name == "svc-appli"
        else s
        for s in ctx.services
    )
    routes = (ctx.routes[0].model_copy(update={"gateway": "203.0.113.9"}), *ctx.routes[1:])
    changed = with_context(
        document, addresses=addresses, interfaces=interfaces, services=services, routes=routes
    )
    again = _again(changed)
    server = next(a for a in again.addresses if a.name == "srv-web")
    assert (server.value, server.comment) == ("192.0.2.140", "Déplacé")
    outside = again.interfaces[0]
    assert (outside.comment, outside.enabled) == ("Fibre", False)
    assert outside.addresses == ctx.interfaces[0].addresses  # adresse de secours comprise
    assert again.routes[0].gateway == "203.0.113.9"
    # Un service à plusieurs plages n'existe pas en objet : il devient un groupe.
    group = next(g for g in again.service_groups if g.name == "svc-appli")
    assert len(group.member_ids) == 2


def test_modified_service_groups_keep_or_change_their_nature() -> None:
    document = fixture("asa.txt").document
    ctx = document.devices[0].contexts[0]
    udp = next(s for s in ctx.services if s.name == "udp/53")
    groups = {g.name: g for g in ctx.service_groups}
    updated = {
        "web": groups["web"].model_copy(update={"member_ids": groups["web"].member_ids[:1]}),
        "diagnostic": groups["diagnostic"].model_copy(update={"comment": "Ping"}),
        "TCPUDP": groups["TCPUDP"].model_copy(
            update={"member_ids": groups["TCPUDP"].member_ids[:1]}
        ),
        "dns": groups["dns"].model_copy(update={"member_ids": (udp.id,), "comment": "UDP seul"}),
    }
    text = render(
        with_context(document, service_groups=tuple(updated.get(n, g) for n, g in groups.items()))
    ).text
    assert "object-group service web tcp\n port-object eq 80\n" in text
    assert "object-group icmp-type diagnostic\n icmp-object 8\n icmp-object 0\n" in text
    assert "object-group protocol TCPUDP\n protocol-object udp\n" in text
    assert "object-group service dns\n service-object udp destination eq 53\n" in text


def test_modified_administration_keeps_true_lines() -> None:
    document = fixture("asa.txt").document
    admin = document.devices[0].contexts[0].admin_access
    assert admin is not None
    services = tuple(
        s.model_copy(update={"protocols": tuple(p for p in s.protocols if p != "telnet")})
        for s in admin.services
    )
    changed = admin.model_copy(
        update={
            "services": services,
            "session_timeout_minutes": 5,
            "ntp_servers": ("192.0.2.99",),
            "syslog_servers": ("192.0.2.98",),
            "banner": "Nouvelle bannière",
        }
    )
    result = render(with_context(document, admin_access=changed))
    lines = result.text.splitlines()
    assert "ssh 192.0.2.0 255.255.255.128 inside" in lines
    assert "ssh timeout 5" in lines and "ssh timeout 30" not in lines
    assert "ntp server 192.0.2.99" in lines and not any("192.0.2.52" in x for x in lines)
    assert "banner login Nouvelle bannière" in lines
    assert not any(line.startswith("telnet 192") for line in lines)
    assert "admin.incomplete" in features(result)  # serveur syslog : interface inconnue
    assert any(line.startswith("snmp-server host inside 192.0.2.51 community") for line in lines)


def test_modified_nat() -> None:
    document = fixture("asa.txt").document
    ctx = document.devices[0].contexts[0]
    target = next(a.id for a in ctx.addresses if a.name == "vpn-siege")
    bases = []
    for base in ctx.nat_rulebases:
        changed = tuple(
            r.model_copy(update={"enabled": True, "comment": f"Règle {r.name}"})
            if "objet" not in r.name
            else r.model_copy(update={"translated_source_id": target})
            for r in base.rules
        )
        bases.append(base.model_copy(update={"rules": changed}))
    again = _again(with_context(document, nat_rulebases=tuple(bases)))
    found = nat_rules(again)
    assert found["manuel #2"].comment == "Règle manuel #2"
    assert names(again, found["manuel #2"].translated_source_id) == "plage-vpn"
    assert found["after-auto #1"].enabled
    assert names(again, found["objet srv-web"].translated_source_id) == "vpn-siege"
    # Ordre inversé : les règles sont réécrites à la suite.
    manual = ctx.nat_rulebases[0]
    turned = manual.model_copy(update={"rules": manual.rules[::-1]})
    result = render(with_context(document, nat_rulebases=(turned, *ctx.nat_rulebases[1:])))
    assert "nat.reordered" in features(result)
    first = context(parse(result.text)).nat_rulebases[0].rules[0]
    assert first.nat_type is NatType.DYNAMIC


def test_modified_ftd_rule_keeps_its_zones() -> None:
    document = fixture("ftd.txt").document
    base = document.devices[0].contexts[0].rulebases[0]
    changed = base.rules[1].model_copy(update={"enabled": False})
    text = render(_with_rules(document, 0, base.rules[0], changed, *base.rules[2:])).text
    line = next(x for x in text.splitlines() if x.endswith("inactive"))
    assert "advanced permit tcp ifc INSIDE any ifc OUTSIDE any object-group Web_|A" in line
    assert "rule-id 268438530 event-log flow-end" in line


# --- Autres constructeurs -------------------------------------------------------------------------


@pytest.mark.parametrize("path", FOREIGN, ids=lambda p: p.stem)
def test_conversion_never_widens(path: Path) -> None:
    """Toute autorisation active écrite est contenue dans la règle d'origine de même nom."""
    document = _load(path)
    result = render(document)
    written = parse(result.text)
    assert render(written.document).text == result.text
    contexts = [c for device in document.devices for c in device.contexts]
    outputs = [c for device in written.document.devices for c in device.contexts]
    assert len(contexts) == len(outputs)
    for before, after in zip(contexts, outputs, strict=True):
        assert cisco.EXT_IMPLICIT_PERMIT not in after.vendor_extensions
        origin = ContextIndex(before)
        index = ContextIndex(after)
        known = {r.name[:99]: r for base in before.rulebases for r in base.rules}
        for base in after.rulebases:
            for rule in base.rules:
                if not rule.enabled or rule.action is not Action.ALLOW or rule.comment is None:
                    continue
                original = known[rule.comment.split("\n")[0]]
                assert original.enabled and original.action is Action.ALLOW
                pairs: list[tuple[AddressSet, AddressSet]] = [
                    (
                        index.resolve_addresses(rule.sources),
                        origin.resolve_addresses(original.sources),
                    ),
                    (
                        index.resolve_addresses(rule.destinations),
                        origin.resolve_addresses(original.destinations),
                    ),
                ]
                assert all(inner.issubset(outer) for inner, outer in pairs)
                assert index.resolve_services(rule.services).issubset(
                    origin.resolve_services(original.services)
                )
                assert original.destination_zones == "any"
                assert original.applications == "any" and original.users == "any"


@pytest.mark.parametrize("path", [*TEXTS, EXPORT], ids=lambda p: p.stem)
@pytest.mark.parametrize("vendor", ["paloalto", "fortinet", "checkpoint"])
def test_cisco_to_other_vendors(path: Path, vendor: str) -> None:
    renderer = next(r for r in RENDERERS if r.vendor.value == vendor)
    result = renderer.render(_load(path))
    assert detect_parser(result.text.encode()).vendor.value == vendor
    blocking = {i.feature for i in result.report.issues if i.severity is Severity.BLOCKING}
    if path.stem == "asa":
        assert {"policy.unreadable", "policy.address_space"} <= blocking
    if path == EXPORT:  # critères non modélisés : la règle convertie serait plus large
        assert blocking
    if path.stem == "multi_context":
        assert {"policy.security_level", "policy.outbound_acl"} <= blocking


def test_foreign_document() -> None:
    document = foreign_document()
    result = render(document)
    text = result.text
    assert "same-security-traffic permit inter-interface" in text
    assert "access-list lan_access_in extended deny object https any object web" in text
    assert "access-group lan_access_in in interface lan" in text
    assert "username root password FWAUDIT-SECRET-REF:" in text
    assert {"policy.reject", "policy.profiles", "secret.marker", "interface.names"} <= features(
        result
    )
    assert get_renderer(Vendor.CISCO).name == "cisco.asa"


def test_foreign_document_without_policy_denies_everything() -> None:
    document = with_context(foreign_document(), rulebases=(), nat_rulebases=())
    ctx = context(parse(render(document).text))
    (only,) = rules(ctx).values()
    assert only.action is Action.DENY and only.sources == "any"


def _rule_text(update: dict[str, Any], **ctx_update: Any) -> tuple[str, set[str]]:
    """Dernière entrée écrite pour la règle du document étranger, modifiée."""
    document = foreign_document()
    base = document.devices[0].contexts[0].rulebases[0]
    allowed = {"action": Action.ALLOW, **update}
    changed = base.model_copy(update={"rules": (base.rules[0].model_copy(update=allowed),)})
    result = render(with_context(document, rulebases=(changed,), **ctx_update))
    lines = [x for x in result.text.splitlines() if x.startswith("access-list") and " permit " in x]
    return lines[0], features(result)


@pytest.mark.parametrize(
    "update",
    [
        {"destination_zones": "ZONE"},
        {"negate_source": True},
        {"vendor_extensions": {cisco.EXT_APPROXIMATED: ["URL"]}},
    ],
)
def test_permit_that_cannot_be_exact_is_inactive(update: dict[str, Any]) -> None:
    zone = foreign_document().devices[0].contexts[0].zones[0].id
    values = {k: (zone,) if v == "ZONE" else v for k, v in update.items()}
    line, found = _rule_text(values)
    assert line.endswith("inactive") and "policy.widened" in found


def test_exact_permit_is_active() -> None:
    line, found = _rule_text({"log": LogSetting(at_end=True)})
    assert line == "access-list lan_access_in extended permit object https any object web log"
    assert "policy.widened" not in found


def test_negated_deny_covers_the_excluded_addresses() -> None:
    """Refuser « tout sauf A » devient « tout refuser », jamais « refuser A »."""
    document = foreign_document()
    base = document.devices[0].contexts[0].rulebases[0]
    changed = base.rules[0].model_copy(update={"negate_destination": True})
    document = with_context(document, rulebases=(base.model_copy(update={"rules": (changed,)}),))
    text = render(document).text
    assert "extended deny object https any any\n" in text


def test_unwritable_addresses() -> None:
    document = foreign_document()
    ctx = document.devices[0].contexts[0]
    web = next(a for a in ctx.addresses if a.name == "web")
    for update in (
        {
            "kind": AddressKind.WILDCARD,
            "value": "192.0.2.0",
            "value_end": str(ipaddress.IPv4Address(5)),
        },
        {"kind": AddressKind.FQDN, "value": "*.example.com"},
    ):
        others = tuple(a for a in ctx.addresses if a.id != web.id)
        line, found = _rule_text({}, addresses=(*others, web.model_copy(update=update)))
        assert line.endswith("inactive")
        assert {"object.unsupported", "policy.widened"} <= found


def test_address_space_mismatch_is_blocking() -> None:
    """Règle ASA visant l'adresse réelle d'un serveur publié : l'autre format attend la publique."""
    result = parse(
        BASE
        + "object network reel\n host 192.0.2.10\nobject network public\n host 203.0.113.10\n"
        + "access-list entree extended permit ip any object reel\n"
        + "access-list entree extended permit ip any host 192.0.2.99\n"
        + "access-group entree in interface outside\n"
        + "object network reel\n nat (inside,outside) static public\n"
    )
    issues = get_renderer(Vendor.PALOALTO).render(result.document).report.issues
    found = [i for i in issues if i.feature == "policy.address_space"]
    assert len(found) == 1 and "entree #1" in found[0].explanation
    assert "policy.address_space" not in features(render(result.document))


def test_implicit_allow_becomes_a_final_rule() -> None:
    document = foreign_document()
    base = document.devices[0].contexts[0].rulebases[0]
    allowed = base.model_copy(update={"implicit_action": Action.ALLOW})
    result = render(with_context(document, rulebases=(allowed,)))
    assert "access-list lan_access_in extended permit ip any any\n" in result.text
    assert "policy.implicit_allow" in features(result)


def test_unknown_blocks_are_reported() -> None:
    result = ace("extended permit ip any any")
    ctx = context(result)
    assert not ctx.unparsed
    document = _load(VENDORS / "fortinet" / "fortigate.conf")
    assert "unparsed" in features(render(document))


@settings(suppress_health_check=[HealthCheck.too_slow], deadline=None, max_examples=60)
@given(document=documents())
def test_any_document_renders_and_reads_back(document: NirDocument) -> None:
    text = render(document).text
    again = parse(text)
    assert render(again.document).text == text


def test_strategy_metadata_is_synthetic() -> None:
    assert META.parser == "synthetic"


# --- Formes de règles et d'objets propres au rendu ------------------------------------------------


def test_interface_scoped_rulebase_of_another_vendor() -> None:
    document = foreign_document()
    ctx = document.devices[0].contexts[0]
    base = ctx.rulebases[0].model_copy(
        update={
            "match_scope": MatchScope.INTERFACE_IN,
            "name": "entrée lan",
            "interface_id": ctx.interfaces[0].id,
        }
    )
    text = render(with_context(document, rulebases=(base,))).text
    bindings = [line for line in text.splitlines() if line.startswith("access-group")]
    assert len(bindings) == 1 and bindings[0].endswith(" in interface lan")


def test_zone_without_interface_is_blocking() -> None:
    document = foreign_document()
    ctx = document.devices[0].contexts[0]
    orphan = ctx.zones[0].model_copy(
        update={"id": make_id("zone", ctx.id, "vide"), "name": "vide", "interface_ids": ()}
    )
    base = ctx.rulebases[0]
    rule = base.rules[0].model_copy(update={"source_zones": (orphan.id,)})
    result = render(
        with_context(
            document,
            zones=(*ctx.zones, orphan),
            rulebases=(base.model_copy(update={"rules": (rule,)}),),
        )
    )
    issues = [i for i in result.report.issues if i.feature == "policy.zone"]
    assert [i.severity for i in issues] == [Severity.BLOCKING]


def test_secondary_address_is_reported() -> None:
    document = foreign_document()
    port = document.devices[0].contexts[0].interfaces[0]
    changed = port.model_copy(update={"addresses": ("192.0.2.1/24", "198.51.100.1/24")})
    result = render(with_context(document, interfaces=(changed,)))
    assert "interface.secondary" in features(result)
    assert "198.51.100.1" not in result.text


def test_foreign_nat_forms() -> None:
    """Un NAT exprimable est écrit ; un service traduit sans service d'origine est signalé."""
    document = foreign_document()
    ctx = document.devices[0].contexts[0]
    web = next(a.id for a in ctx.addresses if a.name == "web")
    https = next(s.id for s in ctx.services if s.name == "https")
    base = ctx.nat_rulebases[0]
    template = base.rules[0].model_copy(
        update={"translated_source_id": None, "translated_destination_id": None}
    )
    variants: list[dict[str, Any]] = [
        {"nat_type": NatType.DYNAMIC, "translated_source_id": web},
        {
            "nat_type": NatType.DESTINATION,
            "original_sources": "any",
            "original_destinations": (web,),
            "translated_destination_id": web,
            "original_services": (https,),
        },
        {"nat_type": NatType.STATIC, "translated_service_id": https},
    ]
    found = tuple(
        template.model_copy(
            update={"id": make_id("nat_rule", ctx.id, str(i)), "name": f"n{i}", **variant}
        )
        for i, variant in enumerate(variants)
    )
    document = with_context(document, nat_rulebases=(base.model_copy(update={"rules": found}),))
    result = render(document)
    lines = [x for x in result.text.splitlines() if x.startswith("nat ")]
    assert len(lines) == 2
    assert "source dynamic web web" in lines[0]
    assert "destination static web web service https https" in lines[1]
    assert any(i.feature.startswith("nat.") for i in result.report.issues)
