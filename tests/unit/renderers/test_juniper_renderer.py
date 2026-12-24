"""Renderer Junos : aller-retour, documents modifiés et documents d'autres constructeurs."""

import random
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import AddressKind, PortRange
from fwaudit.model.policy import (
    Action,
    Context,
    LogSetting,
    MatchScope,
    NatRule,
    NatType,
    SecurityRule,
)
from fwaudit.model.report import Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.juniper.state import clean_name, distinct
from fwaudit.renderers.registry import RENDERERS, get_renderer
from fwaudit.vendors import juniper
from tests.unit.model.strategies import META, documents
from tests.unit.parsers.cisco.helpers import (
    context,
    features,
    names,
    nat_rules,
    request,
    rules,
    with_context,
)
from tests.unit.parsers.juniper.helpers import (
    FIXTURES,
    GLOBAL,
    PAIR,
    fixture,
    junos,
    parse,
    policy,
    render,
)
from tests.unit.renderers.test_paloalto_renderer import foreign_document

ALL = sorted(FIXTURES.iterdir())
SETS = [path for path in ALL if path.suffix == ".set"]
FOREIGN = sorted(
    path
    for name in ("paloalto", "fortinet", "checkpoint", "panorama", "cisco")
    for path in (FIXTURES.parent / name).iterdir()
    if path.is_file()
)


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


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.name)
def test_round_trip(path: Path) -> None:
    first = _load(path)
    result = render(first)
    second = parse(result.text).document
    assert nir_equivalent(first, second)
    assert render(second).text == result.text
    assert features(result) <= {"secret.marker"}


@pytest.mark.parametrize("path", SETS, ids=lambda p: p.stem)
def test_unchanged_lines_are_rewritten_as_they_were(path: Path) -> None:
    def commands(text: str) -> list[str]:
        ignored = ("NotAReal", "FWAUDIT-SECRET-REF")
        return [x for x in text.splitlines() if not any(word in x for word in ignored)]

    assert commands(render(_load(path)).text) == commands(path.read_text("utf-8"))


def _mutated(lines: list[str], source: random.Random) -> str:
    vocabulary = ["any", "192.0.2.5/32", "0", "srv-web", "trust", "tcp", "permit", "apply-groups"]
    changed = list(lines)
    for _ in range(source.randint(1, 5)):
        index = source.randrange(len(changed))
        operation = source.randrange(5)
        if operation == 0:
            del changed[index]
        elif operation == 1:
            changed.insert(index, source.choice(lines))
        elif operation == 2:
            words = changed[index].split(" ")
            changed.append(" ".join(["deactivate", *words[1 : source.randint(2, len(words))]]))
        else:
            words = changed[index].split(" ")
            position = source.randrange(1, len(words)) if len(words) > 1 else 0
            words[position : position + (operation == 3)] = [source.choice(vocabulary)]
            changed[index] = " ".join(words)
    return "\n".join(changed)


@pytest.mark.parametrize("path", SETS, ids=lambda p: p.stem)
def test_altered_configurations_round_trip(path: Path) -> None:
    """Quelle que soit la configuration, ce qui a été compris survit à l'aller-retour."""
    lines = path.read_text("utf-8").splitlines()
    for seed in range(80):
        first = parse(_mutated(lines, random.Random(seed))).document  # noqa: S311 - reproductible
        text = render(first).text
        second = parse(text).document
        assert nir_equivalent(first, second), seed
        assert render(second).text == text, seed


def test_document_without_device() -> None:
    with pytest.raises(ValidationError, match="sans équipement"):
        render(fixture("srx.set").document.model_copy(update={"devices": ()}))


# --- Documents modifiés ---------------------------------------------------------------------------


def _with_rules(document: NirDocument, found: tuple[SecurityRule, ...]) -> NirDocument:
    base = document.devices[0].contexts[0].rulebases[0]
    return with_context(document, rulebases=(base.model_copy(update={"rules": found}),))


def _bare(rule: SecurityRule, name: str, **update: Any) -> SecurityRule:
    """Règle nouvelle, sans origine, faite sur le modèle de ``rule``."""
    fresh = {"id": make_id("rule", "test", name), "name": name, "vendor_extensions": {}}
    return rule.model_copy(update={**fresh, **update})


def test_modified_policy_keeps_what_the_model_ignores() -> None:
    document = fixture("srx.set").document
    ctx = context(fixture("srx.set"))
    found = rules(ctx)
    changed: dict[str, dict[str, Any]] = {
        "web-entrant": {"comment": "Revu", "log": LogSetting(at_end=True), "services": "any"},
        "navigation": {"action": Action.REJECT, "profile_ids": ()},
        "ancienne": {"enabled": True},
        "administration": {"enabled": False},
    }
    updated = tuple(r.model_copy(update=changed.get(r.name, {})) for r in found.values())
    text = render(_with_rules(document, updated)).text
    assert "policy web-entrant then count\n" in text  # option hors du modèle
    assert "policy web-entrant then log session-init" not in text
    assert "policy navigation then permit" not in text
    again = rules(_again(_with_rules(document, updated)))
    assert list(again) == list(found)
    assert again["web-entrant"].comment == "Revu" and again["web-entrant"].services == "any"
    assert again["web-entrant"].profile_ids and not again["navigation"].profile_ids
    assert again["navigation"].action is Action.REJECT
    assert again["ancienne"].enabled and not again["administration"].enabled


def test_new_policies_take_their_place() -> None:
    document = fixture("srx.set").document
    first, second, *rest = document.devices[0].contexts[0].rulebases[0].rules
    pair = _bare(first, "ajout paire", comment=None)
    wide = _bare(rest[-1], "ajout-global", schedule_id=None)
    updated = (first, pair, second, *rest[:-1], wide, rest[-1])
    again = _again(_with_rules(document, updated))
    assert [r.name for r in again.rulebases[0].rules] == [r.name.replace(" ", "_") for r in updated]


def test_policy_after_a_global_one_becomes_global() -> None:
    """Une politique de paire de zones passerait avant : l'ordre voulu serait perdu."""
    document = fixture("srx.set").document
    *pairs, last, final = document.devices[0].contexts[0].rulebases[0].rules
    dns = next(r for r in pairs if r.name == "dns")
    others = [r for r in pairs if r is not dns]
    updated = _with_rules(document, (*others, last, dns, final))
    before = ContextIndex(document.devices[0].contexts[0]).resolve_addresses(dns.destinations)
    again = _again(updated)
    found = rules(again)
    assert list(found)[-3:] == [last.name, "dns", final.name]
    moved = found["dns"]
    assert moved.vendor_extensions[juniper.EXT_SCOPE] == juniper.SCOPE_GLOBAL
    # L'adresse vient du carnet de la zone : elle est recopiée dans le carnet global.
    assert names(again, moved.destinations) == ["fwaudit-srv-web"]
    assert ContextIndex(again).resolve_addresses(moved.destinations) == before


def test_reordered_policies_are_rewritten_in_sequence() -> None:
    document = fixture("srx.set").document
    first, second, *rest = document.devices[0].contexts[0].rulebases[0].rules
    updated = _with_rules(document, (second, first, *rest))
    assert "policy.reordered" in features(render(updated))
    assert list(rules(_again(updated)))[:2] == [second.name, first.name]


def test_changing_an_inherited_policy_is_reported() -> None:
    document = fixture("groupes.conf").document
    first, *rest = document.devices[0].contexts[0].rulebases[0].rules
    changed = first.model_copy(update={"comment": "Revu"})
    assert "groups.changed" in features(render(_with_rules(document, (changed, *rest))))


def test_default_policy_changes() -> None:
    document = fixture("srx.set").document
    base = document.devices[0].contexts[0].rulebases[0]
    opened = with_context(
        document, rulebases=(base.model_copy(update={"implicit_action": Action.ALLOW}),)
    )
    assert "policy.implicit_allow" in features(render(opened))
    assert _again(opened).rulebases[0].implicit_action is Action.ALLOW


def test_modified_objects() -> None:
    document = fixture("srx.set").document
    ctx = document.devices[0].contexts[0]
    addresses = tuple(
        a.model_copy(update={"value": "192.0.2.140", "comment": "Déplacé"})
        if a.name == "srv-web" and juniper.EXT_BOOK not in a.vendor_extensions
        else a
        for a in ctx.addresses
    )
    ports = (PortRange(start=1, end=2), PortRange(start=9, end=9))
    services = tuple(
        s.model_copy(update={"destination_ports": ports}) if s.name == "ntp-interne" else s
        for s in ctx.services
    )
    literal = next(a.id for a in ctx.addresses if a.name == "192.0.2.25")
    groups = tuple(
        g.model_copy(update={"member_ids": (*g.member_ids, literal)}) if g.name == "serveurs" else g
        for g in ctx.address_groups
    )
    extra = next(s.id for s in ctx.services if s.name == "tcp/8443")
    sets = tuple(g.model_copy(update={"member_ids": (extra,)}) for g in ctx.service_groups)
    schedules = tuple(s.model_copy(update={"comment": "Semaine"}) for s in ctx.schedules)
    changed = with_context(
        document,
        addresses=addresses,
        services=services,
        address_groups=groups,
        service_groups=sets,
        schedules=schedules,
    )
    assert "application ntp-interne inactivity-timeout 60\n" in render(changed).text
    again = _again(changed)
    server = next(a for a in again.addresses if a.comment == "Déplacé")
    assert server.value == "192.0.2.140"
    group = {g.name: names(again, g.member_ids) for g in again.address_groups}
    assert group["serveurs"] == ["srv-web", "fwaudit-192.0.2.25", "imprimantes"]
    applications = {g.name: names(again, g.member_ids) for g in again.service_groups}
    assert applications["ntp-interne"] == ["udp/src:123/1-2", "udp/src:123/9"]
    assert applications["dns"] == ["tcp-8443_2"]  # « tcp-8443 » est déjà pris
    assert again.schedules[0].comment == "Semaine"
    assert "sunday exclude" in str(again.schedules[0].recurrence)


def test_modified_zone_book_and_opaque_member() -> None:
    zone = "security zones security-zone trust address-book"
    document = junos(
        f"{zone} address a 192.0.2.9/32",
        f"{zone} address-set s address a",
        f"{zone} address-set s address absent",
        *policy("p", "match source-address s"),
    ).document
    ctx = document.devices[0].contexts[0]
    groups = tuple(
        g if g.dynamic_filter else g.model_copy(update={"comment": "Revu"})
        for g in ctx.address_groups
    )
    text = render(with_context(document, address_groups=groups)).text
    assert f"set {zone} address-set s address absent\n" in text
    assert f"set {zone} address-set s description Revu\n" in text


def test_modified_system() -> None:
    document = fixture("srx.set").document
    ctx = document.devices[0].contexts[0]
    outside, inside, *others = ctx.interfaces
    interfaces = (
        outside.model_copy(update={"addresses": ("203.0.113.3/24",), "enabled": False}),
        inside.model_copy(update={"comment": None}),
        *others,
    )
    zones = tuple(
        z.model_copy(update={"comment": "Exposée", "interface_ids": z.interface_ids[:1]})
        if z.name == "untrust"
        else z
        for z in ctx.zones
    )
    first, second = ctx.routes
    routes = (
        first.model_copy(update={"gateway": "203.0.113.9", "metric": 20}),
        second.model_copy(update={"interface_id": None}),
    )
    device = document.devices[0].model_copy(update={"name": "fw-renomme"})
    changed = with_context(
        document.model_copy(update={"devices": (device,)}),
        interfaces=interfaces,
        zones=zones,
        routes=routes,
    )
    result = render(changed)
    assert "route.unconverted" in features(result)
    assert "set security zones security-zone untrust screen protection-internet\n" in result.text
    parsed = parse(result.text)
    assert parsed.document.devices[0].name == "fw-renomme"
    again = context(parsed)
    port = next(i for i in again.interfaces if i.name == "ge-0/0/0.0")
    assert (port.addresses, port.enabled) == (("203.0.113.3/24",), False)
    assert next(z for z in again.zones if z.name == "untrust").comment == "Exposée"
    assert [(r.gateway, r.metric) for r in again.routes] == [("203.0.113.9", 20)]


def test_gateways_with_different_preferences_are_reported() -> None:
    static = "routing-options static route 198.51.100.0/24 next-hop"
    document = junos(f"{static} 192.0.2.8", f"{static} 192.0.2.9").document
    first, second = document.devices[0].contexts[0].routes
    changed = with_context(document, routes=(first.model_copy(update={"metric": 9}), second))
    assert "route.preference" in features(render(changed))


def test_modified_administration_keeps_true_lines() -> None:
    document = fixture("srx.set").document
    admin = document.devices[0].contexts[0].admin_access
    assert admin is not None
    services = tuple(
        s.model_copy(update={"protocols": tuple(p for p in s.protocols if p != "https")})
        for s in admin.services
    )
    changed = admin.model_copy(
        update={
            "services": services,
            "session_timeout_minutes": 5,
            "ntp_servers": ("192.0.2.99",),
            "aaa_servers": ("192.0.2.98",),
            "banner": "Nouvelle bannière",
            "local_accounts": tuple(a for a in admin.local_accounts if a.name == "root"),
        }
    )
    result = render(with_context(document, admin_access=changed))
    assert "admin.incomplete" in features(result)  # serveur AAA : type inconnu
    assert "set system services ssh root-login deny\n" in result.text
    assert "login user exploitation" not in result.text
    again = context(parse(result.text)).admin_access
    assert again is not None
    assert again.session_timeout_minutes == 5
    assert again.ntp_servers == ("192.0.2.99",) and again.syslog_servers == ("192.0.2.251",)
    assert again.banner == "Nouvelle bannière"
    assert [a.name for a in again.local_accounts] == ["root"]
    inside = again.services[0]
    assert inside.protocols == ("ping", "ssh")


def _nat_update(document: NirDocument, **changes: dict[str, Any]) -> NirDocument:
    ctx = document.devices[0].contexts[0]
    bases = tuple(
        b.model_copy(
            update={
                "rules": tuple(
                    r.model_copy(update=changes.get(r.name.replace("-", "_"), {})) for r in b.rules
                )
            }
        )
        for b in ctx.nat_rulebases
    )
    return with_context(document, nat_rulebases=bases)


def test_modified_nat() -> None:
    document = fixture("srx.set").document
    changed = _nat_update(
        document,
        navigation={"comment": "Revu", "enabled": False},
        publier_web={"comment": "Publié"},
        messagerie={"comment": "Courrier"},
        exempter={"comment": "Exemption"},
        reste={"source_zones": "any"},
    )
    result = render(changed)
    assert {"nat.rule_set_overlap", "nat.proxy_arp"} <= features(result)
    again = context(parse(result.text))
    found = nat_rules(again)
    assert found["navigation"].comment == "Revu" and not found["navigation"].enabled
    before = nat_rules(context(fixture("srx.set")))
    for name in ("navigation", "publier-web", "messagerie", "exempter"):
        assert found[name].nat_type is before[name].nat_type
        for key in ("source_zones", "destination_zones", "original_services"):
            assert getattr(found[name], key) == getattr(before[name], key)
    assert found["exempter"].vendor_extensions[juniper.EXT_NAT_OFF]
    assert found["reste"].vendor_extensions[juniper.EXT_RULE_SET] == "fwaudit-source-1"
    assert found["publier-web"].vendor_extensions[juniper.EXT_RULE_SET] == "depuis-internet"


# --- Autres constructeurs -------------------------------------------------------------------------


@pytest.mark.parametrize("path", FOREIGN, ids=lambda p: f"{p.parent.name}-{p.stem}")
def test_conversion_never_widens(path: Path) -> None:
    """Toute autorisation active écrite est contenue dans la règle d'origine de même rang."""
    document = _load(path)
    for device in document.devices:
        single = document.model_copy(update={"devices": (device,)})
        written = parse(render(single).text)
        assert render(written.document).text == render(single).text
        outputs = written.document.devices[0].contexts
        outputs = outputs[-len(device.contexts) :]
        for before, after in zip(device.contexts, outputs, strict=True):
            _check_contained(before, after)


def _check_contained(before: Context, after: Context) -> None:
    origin, index = ContextIndex(before), ContextIndex(after)
    originals = [r for base in before.rulebases for r in base.rules]
    produced = [r for base in after.rulebases for r in base.rules]
    assert len(originals) == len(produced)
    for original, rule in zip(originals, produced, strict=True):
        if not rule.enabled or rule.action is not Action.ALLOW:
            continue
        assert original.enabled and original.action is Action.ALLOW
        assert index.resolve_addresses(rule.sources).issubset(
            origin.resolve_addresses(original.sources)
        )
        assert index.resolve_addresses(rule.destinations).issubset(
            origin.resolve_addresses(original.destinations)
        )
        assert index.resolve_services(rule.services).issubset(
            origin.resolve_services(original.services)
        )
        assert (rule.negate_source, rule.negate_destination) == (
            original.negate_source,
            original.negate_destination,
        )
        assert original.applications == "any" and original.users == "any"
        if original.destination_zones != "any":
            assert rule.destination_zones != "any"
            assert len(rule.destination_zones) == len(original.destination_zones)


def test_several_devices_are_separated() -> None:
    result = render(_load(FIXTURES.parent / "checkpoint" / "management_export.json"))
    assert "device.several" in features(result)
    assert "# ===== Équipement 2 : gw-siege =====" in result.text


@pytest.mark.parametrize("vendor", ["paloalto", "fortinet", "checkpoint", "cisco"])
@pytest.mark.parametrize("path", ALL, ids=lambda p: p.name)
def test_junos_to_other_vendors(path: Path, vendor: str) -> None:
    renderer = next(r for r in RENDERERS if r.vendor.value == vendor)
    result = renderer.render(_load(path))
    assert detect_parser(result.text.encode()).vendor.value == vendor
    blocking = {i.feature for i in result.report.issues if i.severity is Severity.BLOCKING}
    if path.name == "srx.set":
        assert "policy.host_zone" in blocking
        assert ("policy.address_space" in blocking) is (vendor != "cisco")


@pytest.mark.parametrize("vendor", [v for v in Vendor if v is not Vendor.JUNIPER])
def test_points_to_review_when_leaving_junos(vendor: Vendor) -> None:
    document = junos(
        "security forwarding-options family inet6 mode packet-based",
        "security nat source rule-set rs from routing-instance r",
        "security nat source rule-set rs rule a then source-nat interface",
        "security nat source rule-set rs rule b then source-nat pool absent",
        *policy("p", "match url-category News"),
        f"{PAIR} incomplete match source-address any",
    ).document
    found = features(get_renderer(vendor).render(document))
    assert {
        "policy.packet_mode",
        "policy.approximated",
        "policy.unreadable",
        "nat.approximated",
        "nat.unreadable",
    } <= found


def test_foreign_document() -> None:
    result = render(foreign_document())
    assert get_renderer(Vendor.JUNIPER).name == juniper.PARSER_NAME
    assert {"policy.profiles", "secret.marker", "interface.names"} <= features(result)
    prefix = f"set {GLOBAL}"
    assert f"{prefix} " in result.text
    assert "match from-zone lan\n" in result.text
    ctx = context(parse(result.text))
    assert ctx.rulebases[0].implicit_action is Action.DENY


def _rule(update: dict[str, Any], **ctx_update: Any) -> tuple[SecurityRule, set[str]]:
    """Règle du document étranger, acceptée et modifiée, telle que relue après conversion."""
    document = foreign_document()
    base = document.devices[0].contexts[0].rulebases[0]
    base_update: dict[str, Any] = {
        k: update.pop(k) for k in ("match_scope", "interface_id") if k in update
    }
    changed = base.model_copy(
        update={
            "rules": (base.rules[0].model_copy(update={"action": Action.ALLOW, **update}),),
            **base_update,
        }
    )
    result = render(with_context(document, rulebases=(changed,), **ctx_update))
    (rule,) = rules(context(parse(result.text))).values()
    return rule, features(result)


def test_exact_permit_is_active() -> None:
    rule, found = _rule({"negate_source": False, "log": LogSetting(at_end=True)})
    assert rule.enabled and rule.log.at_end
    assert "policy.widened" not in found


def test_interface_access_lists_become_zones() -> None:
    ctx = foreign_document().devices[0].contexts[0]
    port = ctx.interfaces[0]
    scope = {"interface_id": port.id, "source_zones": "any"}
    rule, found = _rule({**scope, "match_scope": MatchScope.INTERFACE_IN})
    assert rule.enabled and rule.source_zones != "any"
    rule, found = _rule({**scope, "match_scope": MatchScope.INTERFACE_OUT})
    assert not rule.enabled and {"policy.widened", "policy.outbound_acl"} <= found
    zones = tuple(z.model_copy(update={"interface_ids": ()}) for z in ctx.zones)
    rule, found = _rule({**scope, "match_scope": MatchScope.INTERFACE_IN}, zones=zones)
    assert not rule.enabled


def test_implicit_allow_becomes_the_default_policy() -> None:
    document = foreign_document()
    base = document.devices[0].contexts[0].rulebases[0]
    allowed = base.model_copy(update={"implicit_action": Action.ALLOW})
    result = render(with_context(document, rulebases=(allowed,)))
    assert "set security policies default-policy permit-all\n" in result.text


def test_unwritable_addresses() -> None:
    ctx = foreign_document().devices[0].contexts[0]
    web = next(a for a in ctx.addresses if a.name == "web")
    update = {"kind": AddressKind.FQDN, "value": "*.example.com"}
    others = tuple(a for a in ctx.addresses if a.id != web.id)
    rule, found = _rule({}, addresses=(*others, web.model_copy(update=update)))
    assert not rule.enabled
    assert {"object.unconverted", "policy.widened"} <= found


def _nat(rule: dict[str, Any], **update: Any) -> tuple[list[NatRule], Context, set[str]]:
    """Règles NAT relues après conversion d'une règle étrangère."""
    document = _load(FIXTURES.parent / "cisco" / "asa.txt")
    ctx = document.devices[0].contexts[0]
    known = {a.name: a.id for a in (*ctx.addresses, *ctx.address_groups, *ctx.services)}
    zones = {z.name: z.id for z in ctx.zones}

    def convert(value: Any) -> Any:
        if isinstance(value, tuple):
            return tuple(convert(v) for v in value)
        return known.get(value, zones.get(value, value))

    base = ctx.nat_rulebases[0]
    fresh = {
        "id": make_id("nat_rule", "test", "r"),
        "name": "r",
        "nat_type": NatType.SOURCE,
        **{k: convert(v) for k, v in rule.items()},
    }
    changed = base.model_copy(update={"rules": (NatRule.model_validate(fresh),)})
    result = render(with_context(document, nat_rulebases=(changed,), **update))
    again = context(parse(result.text))
    return list(nat_rules(again).values()), again, features(result)


INSIDE_OUT = {"source_zones": ("inside",), "destination_zones": ("outside",)}


def test_foreign_nat_forms() -> None:
    (one,), ctx, _ = _nat(
        {
            **INSIDE_OUT,
            "nat_type": NatType.STATIC,
            "original_sources": ("srv-web",),
            "translated_source_id": "srv-web-public",
        }
    )
    assert one.nat_type is NatType.DYNAMIC  # pool d'une adresse, ports conservés
    assert names(ctx, one.translated_source_id) == "203.0.113.10"
    (exempt,), _, _ = _nat({"nat_type": NatType.STATIC, "original_sources": ("lan-siege",)})
    assert exempt.vendor_extensions[juniper.EXT_NAT_OFF]
    (ranged,), ctx, _ = _nat(
        {**INSIDE_OUT, "translated_source_id": "plage-vpn", "original_services": ("tcp/443",)}
    )
    assert names(ctx, ranged.translated_source_id) == "198.51.100.10-198.51.100.20"
    both, ctx, found = _nat(
        {
            "nat_type": NatType.DESTINATION,
            "source_zones": ("outside",),
            "destination_zones": ("outside",),
            "original_destinations": ("srv-web-public", "interface outside"),
            "original_services": ("tcp/443",),
            "translated_destination_id": "srv-web",
            "translated_service_id": "tcp/80",
        }
    )
    assert len(both) == 2 and "nat.destination_zone" in found
    assert {names(ctx, r.translated_service_id) for r in both} == {"tcp/80"}
    (off,), _, _ = _nat(
        {"nat_type": NatType.DESTINATION, "original_destinations": ("srv-web-public",)}
    )
    assert off.vendor_extensions[juniper.EXT_NAT_OFF]
    (static,), _, _ = _nat(
        {
            "nat_type": NatType.STATIC,
            "original_destinations": ("srv-web-public",),
            "translated_destination_id": "srv-web",
        }
    )
    assert static.nat_type is NatType.DESTINATION


@pytest.mark.parametrize(
    "rule",
    [
        {"translated_source_id": "srv-web", "translated_destination_id": "srv-web"},
        {
            "nat_type": NatType.STATIC,
            "original_sources": ("lan-siege",),
            "translated_source_id": "vpn-siege",
        },
        {"nat_type": NatType.BIDIRECTIONAL, "original_sources": ("srv-web",)},
        {
            "nat_type": NatType.BIDIRECTIONAL,
            "original_sources": ("srv-web",),
            "translated_source_id": "lan-siege",
        },
        {"original_sources": ("site-partenaire",)},
        {"original_services": ("icmp/8",)},
        {"nat_type": NatType.DESTINATION, "translated_destination_id": "serveurs-internes"},
        {
            "nat_type": NatType.DESTINATION,
            "original_destinations": ("srv-web", "srv-ancien"),
            "translated_destination_id": "lan-siege",
        },
        {
            "nat_type": NatType.DESTINATION,
            "original_destinations": ("srv-web",),
            "original_services": ("tcp/443",),
            "translated_destination_id": "srv-ancien",
            "translated_service_id": "tcp/8000-8010",
        },
        {
            "nat_type": NatType.DESTINATION,
            "original_destinations": ("srv-web",),
            "translated_destination_id": "srv-ancien",
            "translated_service_id": "tcp/443",
        },
    ],
)
def test_nat_without_equivalent_is_reported(rule: dict[str, Any]) -> None:
    found, _, issues = _nat(rule)
    assert not found and "nat.unconverted" in issues


def test_nat_without_zone_is_reported() -> None:
    document = _load(FIXTURES.parent / "cisco" / "asa.txt")
    ctx = document.devices[0].contexts[0]
    ports = tuple(i.model_copy(update={"zone_id": None}) for i in ctx.interfaces)
    base = ctx.nat_rulebases[0]
    rule = base.rules[0].model_copy(
        update={
            "source_zones": "any",
            "destination_zones": "any",
            "nat_type": NatType.SOURCE,
            "translated_source_id": None,
            "translated_destination_id": None,
        }
    )
    bases = (base.model_copy(update={"rules": (rule,)}),)
    bare = with_context(document, zones=(), interfaces=ports, rulebases=(), nat_rulebases=bases)
    assert "nat.unconverted" in features(render(bare))


def test_rule_sets_never_overlap() -> None:
    """Une règle « toutes zones » s'ajoute, à son rang, au rule-set de chaque paire de zones."""
    document = _load(FIXTURES.parent / "cisco" / "asa.txt")
    ctx = document.devices[0].contexts[0]
    zones = {z.name: z.id for z in ctx.zones}
    base = ctx.nat_rulebases[0]

    def source(name: str, **update: Any) -> NatRule:
        return NatRule(
            id=make_id("nat_rule", "t", name), name=name, nat_type=NatType.SOURCE, **update
        )

    outside = (zones["outside"],)
    found = (
        source("a", source_zones=(zones["inside"],), destination_zones=outside),
        source("b", destination_zones=outside),
        source("c", source_zones=(zones["dmz"],), destination_zones=outside),
    )
    changed = with_context(document, nat_rulebases=(base.model_copy(update={"rules": found}),))
    ctx = context(parse(render(changed).text))
    sets: dict[tuple[str, str], list[str]] = {}
    for rule in ctx.nat_rulebases[0].rules:
        for origin in names(ctx, rule.source_zones):
            for target in names(ctx, rule.destination_zones):
                sets.setdefault((origin, target), []).append(rule.name)
    assert sets == {
        ("inside", "outside"): ["a", "b"],
        ("dmz", "outside"): ["b", "c"],
        ("outside", "outside"): ["b"],
    }


def test_names() -> None:
    assert clean_name("Règle n° 2") == "Regle_n_2"
    assert clean_name("junos-http") == "x-junos-http" and clean_name("any") == "x-any"
    assert clean_name("tcp/80", strict=True) == "tcp-80" and clean_name("  ") == "sans-nom"
    long = "a" * 63
    assert distinct(long, {long}) == "a" * 61 + "_2"


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(documents())
def test_any_document_renders_and_reads_back(document: NirDocument) -> None:
    """Tout document valide se rend, et le texte produit se relit sans perte."""
    foreign = document.model_copy(update={"meta": META.model_copy(update={"parser": "autre"})})
    text = render(foreign).text
    if JUNOS.detect(text.encode()) and len(foreign.devices) == 1:
        again = parse(text).document
        assert render(again).text == text


JUNOS = next(p for p in [detect_parser(ALL[1].read_bytes())])
