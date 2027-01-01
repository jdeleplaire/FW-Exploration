"""Objets conservés avec leur contenu, règles par défaut, système et provenance."""

import json
from collections.abc import Iterable

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import NirElement, Origin, OriginLevel
from fwaudit.model.document import from_json, to_json
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import ApplicationKind, UrlCategoryKind
from fwaudit.model.policy import Action, Context, RuleType, Stage
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.paloalto.capture import section_of
from fwaudit.renderers.paloalto import PanosRenderer

from .conftest import context, fixture_bytes, parse_bytes

SHARED = Origin(level=OriginLevel.SHARED)
VSYS = Origin(level=OriginLevel.VSYS, name="vsys1")


@pytest.fixture(scope="module")
def full() -> ParseResult:
    return parse_bytes(fixture_bytes("full_system.xml"))


@pytest.fixture(scope="module")
def merged() -> ParseResult:
    return parse_bytes(fixture_bytes("merged/merged.xml"))


def one[T: NirElement](elements: Iterable[T], name: str) -> T:
    return next(e for e in elements if e.name == name)


def names(ctx: Context) -> dict[str, str]:
    groups = (ctx.applications, ctx.security_profiles, ctx.url_categories, ctx.address_groups)
    return {e.id: e.name for group in groups for e in group}


def features(result: ParseResult) -> set[str]:
    return {issue.feature for issue in result.report.issues}


def test_references_are_sound(full: ParseResult, merged: ParseResult) -> None:
    for result in (full, merged):
        assert ContextIndex(context(result, "vsys1")).problems() == []
        assert from_json(to_json(result.document)) == result.document


# --- Objets ---------------------------------------------------------------------------------


def test_url_lists_and_overrides(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    lists = [u for u in ctx.url_categories if u.name == "urls-bloquees"]
    shared, local = lists
    assert shared.origin == SHARED and shared.overridden_by == VSYS
    assert shared.comment == "Liste commune"
    assert shared.entries == ("interdit.example.com/", "*.example.net/")
    assert local.origin == VSYS and local.overridden_by is None
    assert one(ctx.url_categories, "combinee").kind is UrlCategoryKind.CATEGORY_MATCH
    assert "url-category.type" in features(full)
    rule = ctx.rulebases[0].rules[0]
    assert rule.url_categories[0] == local.id  # le niveau le plus proche l'emporte
    kinds = [next(u.kind for u in ctx.url_categories if u.id == i) for i in rule.url_categories]
    assert kinds == [
        UrlCategoryKind.URL_LIST,
        UrlCategoryKind.EXTERNAL_LIST,
        UrlCategoryKind.CATALOG,
    ]


def test_applications(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    group = one(ctx.applications, "applis-metier")
    assert group.kind is ApplicationKind.GROUP
    assert [names(ctx)[m] for m in group.member_ids] == ["appli-maison", "ssl"]
    assert one(ctx.applications, "appli-maison").kind is ApplicationKind.CUSTOM
    assert one(ctx.applications, "risque-eleve").kind is ApplicationKind.FILTER
    assert one(ctx.applications, "ssl").kind is ApplicationKind.CATALOG
    assert {"application.assumed", "url-category.assumed"} <= features(full)


def test_security_profiles_carry_their_content(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    antivirus = one(ctx.security_profiles, "av-strict")
    values = {"/".join(n or t for t, n in s.path): s.values for s in antivirus.settings}
    assert values == {"decoder/http/action": ("reset-both",), "decoder/smtp/action": ("alert",)}
    group = one(ctx.security_profiles, "profils-sortie")
    assert group.profile_type == "group"
    assert [names(ctx)[m] for m in group.member_ids] == ["av-strict", "filtrage-web", "strict"]
    predefined = one(ctx.security_profiles, "strict")
    assert not predefined.defined and predefined.origin is not None
    assert predefined.origin.level is OriginLevel.PREDEFINED
    unknown = one(ctx.security_profiles, "inconnu")
    assert not unknown.defined and unknown.origin is None
    unreadable = one(ctx.security_profiles, "illisible")
    assert unreadable.settings == ()
    assert any("illisible" in block.text for block in ctx.unparsed)
    assert {"profile.unresolved", "log-profile.unresolved", "profile.unreadable"} <= features(full)


def test_external_lists_and_countries_are_opaque_but_known(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    external = one(ctx.external_lists, "edl-ip")
    assert external.list_type == "ip" and external.source is not None
    assert "motdepasse-synthetique" not in to_json(full.document)
    assert external.source.startswith("https://lecteur:FWAUDIT-SECRET-REF:")
    filters = [g.dynamic_filter for g in ctx.address_groups]
    assert filters == ["external:edl-ip", "region:FR", "external:panw-known-ip-list"]
    assert "address.unresolved" not in features(full)


# --- Politique ------------------------------------------------------------------------------


def test_rule_criteria(full: ParseResult) -> None:
    rule = context(full, "vsys1").rulebases[0].rules[0]
    assert rule.source_hip == ("poste-conforme",) and rule.destination_hip == ()
    assert rule.unmodeled == ("critere-futur",)
    assert rule.log_profile_id is not None
    assert rule.origin == VSYS and rule.stage is Stage.MAIN


def test_default_rules_close_the_policy(full: ParseResult) -> None:
    policy, default = context(full, "vsys1").rulebases
    assert default.stage is Stage.DEFAULT and default.order > policy.order
    intrazone, interzone = default.rules
    assert (intrazone.rule_type, intrazone.action) == (RuleType.INTRAZONE, Action.ALLOW)
    assert intrazone.origin == Origin(level=OriginLevel.PREDEFINED)
    assert not intrazone.log.at_end
    assert (interzone.rule_type, interzone.action) == (RuleType.INTERZONE, Action.DENY)
    assert interzone.origin == VSYS and interzone.log.at_end
    assert interzone.log_profile_id is not None


def test_unreadable_default_rule_is_blocking() -> None:
    data = fixture_bytes("full_system.xml").replace(b"<action>drop</action>", b"<action>x</action>")
    result = parse_bytes(data)
    rule = context(result, "vsys1").rulebases[1].rules[1]
    assert rule.unmodeled == ("default-security-rules",)
    assert result.report.incomplete and "rule.default" in features(result)
    assert any("default-security-rules" in b.name for b in context(result, "vsys1").unparsed)


# --- Système --------------------------------------------------------------------------------


def test_high_availability(full: ParseResult) -> None:
    ha = context(full, "vsys1").high_availability
    assert ha is not None and ha.enabled and ha.encrypted is False
    assert (ha.mode, ha.group_id, ha.peer_address) == ("active-passive", "1", "192.0.2.252")


def test_legacy_high_availability_group() -> None:
    data = fixture_bytes("full_system.xml").replace(
        b"<group>\n            <group-id>1</group-id>", b'<group><entry name="7">'
    )
    data = data.replace(b"</peer-ip>\n          </group>", b"</peer-ip></entry></group>")
    ha = context(parse_bytes(data), "vsys1").high_availability
    assert ha is not None and (ha.group_id, ha.mode) == ("7", "active-passive")


def test_vpn(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    crypto = {p.id: p for p in ctx.crypto_profiles}
    weak = one(ctx.crypto_profiles, "ike-faible")
    assert (weak.encryption, weak.authentication, weak.dh_groups, weak.lifetime_seconds) == (
        ("3des",),
        ("md5",),
        ("group2",),
        28800,
    )
    strong = one(ctx.crypto_profiles, "ipsec-fort")
    assert (strong.dh_groups, strong.lifetime_seconds) == (("group20",), 3600)
    assert one(ctx.crypto_profiles, "ipsec-ah").authentication == ("sha256",)
    gateway = one(ctx.ike_gateways, "gw-site")
    assert (gateway.version, gateway.peer, gateway.authentication, gateway.local_interface) == (
        "ikev2",
        "203.0.113.9",
        "pre-shared-key",
        "ethernet1/1",
    )
    assert [crypto[i].name for i in gateway.crypto_profile_ids] == ["default", "ike-faible"]
    dynamic = one(ctx.ike_gateways, "gw-dynamique")
    assert dynamic.peer == "dynamic" and not dynamic.enabled
    tunnel = one(ctx.vpn_tunnels, "vpn-site")
    assert tunnel.tunnel_interface == "tunnel.1" and len(tunnel.gateway_ids) == 2
    assert crypto[tunnel.crypto_profile_id or ""].name == "ipsec-absent"
    assert {"ike-gateway.unresolved", "crypto-profile.unresolved"} <= features(full)
    assert "psk-synthetique" not in to_json(full.document)


def test_dynamic_routing(full: ParseResult) -> None:
    ctx = context(full, "vsys1")
    found = [(r.router, r.protocol, r.enabled) for r in ctx.routing_protocols]
    assert found == [
        ("vr-principal", "bgp", True),
        ("vr-principal", "ospf", False),
        ("lr-lab/default", "ospf", True),
    ]
    assert {r.name: r.gateway for r in ctx.routes} == {
        "defaut": "192.0.2.254",
        "lab": "192.0.2.253",
    }


def test_sections_keep_every_value(full: ParseResult) -> None:
    sections = {s.section: s for s in context(full, "vsys1").sections}
    interface = sections["network/interface"].settings
    assert [(s.path[-1][0], s.values) for s in interface] == [("mtu", ("1500",))]
    system = {s.path[-1][0]: s.values for s in sections["deviceconfig/system"].settings}
    assert system == {"timezone": ("Europe/Paris",)}
    assert "rulebase/decryption" in sections


def test_unknown_part_is_reported_not_sectioned() -> None:
    data = fixture_bytes("full_system.xml").replace(
        b"</deviceconfig>", b"</deviceconfig><futur><a>1</a></futur>", 1
    )
    result = parse_bytes(data)
    assert [b.name for b in context(result, "vsys1").unparsed if b.name == "futur"] == ["futur"]
    assert any("futur" in i.explanation for i in result.report.issues if i.feature == "unparsed")


@pytest.mark.parametrize("fragment", [b"<tz a='1'/>", b"<m>x<y/></m>", b"<d/><d/>"])
def test_lossy_shapes_stay_raw_blocks(fragment: bytes) -> None:
    data = fixture_bytes("full_system.xml").replace(
        b"<timezone>Europe/Paris</timezone>", b"<timezone>" + fragment + b"</timezone>"
    )
    assert "timezone" in {b.name for b in context(parse_bytes(data), "vsys1").unparsed}


def test_section_lookup() -> None:
    root = ("config", None)
    assert section_of((root, ("devices", None), ("entry", "x"), ("futur", None))) is None
    assert section_of((root, ("mgt-config", None))) == ("mgt-config", 2)
    assert section_of((root, ("shared", None), ("tag", None))) == ("tag", 3)


# --- Configuration fusionnée ----------------------------------------------------------------


def test_evaluation_order_with_pushed_policy(merged: ParseResult) -> None:
    ctx = context(merged, "vsys1")
    policy, default = ctx.rulebases
    shared = Origin(level=OriginLevel.SHARED, pushed=True)
    site = Origin(level=OriginLevel.DEVICE_GROUP, name="site-a", pushed=True)
    assert [(r.name, r.stage, r.origin) for r in policy.rules] == [
        ("pre-commune", Stage.PRE, shared),
        ("pre-vsys", Stage.PRE, site),
        ("locale", Stage.MAIN, VSYS),
        ("post-vsys", Stage.POST, Origin(level=OriginLevel.PANORAMA, pushed=True)),
        ("post-commune", Stage.POST, shared),
    ]
    assert default.rules[0].origin == site and default.rules[0].action is Action.DENY


def test_local_object_overrides_pushed_one(merged: ParseResult) -> None:
    ctx = context(merged, "vsys1")
    pushed, local = [a for a in ctx.addresses if a.name == "srv"]
    assert (pushed.value, pushed.overridden_by) == ("192.0.2.10", VSYS)
    assert local.value == "192.0.2.99"
    assert ctx.rulebases[0].rules[2].destinations == (local.id,)


def test_template_values_keep_their_origin(merged: ParseResult) -> None:
    ctx = context(merged, "vsys1")
    base = Origin(level=OriginLevel.TEMPLATE, name="tpl-base", pushed=True)
    device = Origin(level=OriginLevel.DEVICE)
    admin = ctx.admin_access
    assert admin is not None
    assert admin.value_origins == {"hostname": device, "banner": base}
    system = next(s for s in ctx.sections if s.section == "deviceconfig/system")
    assert {s.path[-1][0]: s.origin for s in system.settings} == {"timezone": base, "domain": None}
    interface = one(ctx.interfaces, "ethernet1/1")
    assert interface.origin is not None and interface.origin.name == "tpl-reseau"
    assert "metadata.tracking" in features(merged)
    assert "operateur" not in json.dumps(merged.document.model_dump(mode="json"))


def test_merged_configuration_has_no_native_export(merged: ParseResult) -> None:
    with pytest.raises(ValidationError, match="fusionnée"):
        PanosRenderer().render(merged.document)


# --- Régressions trouvées par mutation --------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "feature"),
    [
        (b"<action>drop</action>", b"<action>drop</action><action>drop</action>", "rule.default"),
        (b"<member>appli-maison</member>", b"<member></member>", "application-group.unreadable"),
    ],
)
def test_malformed_content_survives_roundtrip(old: bytes, new: bytes, feature: str) -> None:
    first = parse_bytes(fixture_bytes("full_system.xml").replace(old, new))
    second = parse_bytes(PanosRenderer().render(first.document).text.encode())
    assert nir_equivalent(first.document, second.document)
    assert feature in features(first)


def test_duplicate_logical_route_is_reported() -> None:
    data = fixture_bytes("full_system.xml")
    start = data.index(b'<entry name="lab">')
    entry = data[start : data.index(b"</entry>", start) + len(b"</entry>")]
    result = parse_bytes(data.replace(entry, entry + entry))
    assert [r.name for r in context(result, "vsys1").routes].count("lab") == 1
    assert "route.duplicate" in features(result)


def test_empty_value_has_no_origin() -> None:
    data = fixture_bytes("merged/merged.xml").replace(b"Acces reserve", b"")
    admin = context(parse_bytes(data), "vsys1").admin_access
    assert admin is not None and "banner" not in admin.value_origins
