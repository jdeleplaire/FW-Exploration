"""Masquage : chaque dimension, négations, actions, réunions, doutes et ordre d'évaluation."""

from __future__ import annotations

import time
from typing import Any

import pytest

from fwaudit.audit import shadowing as module
from fwaudit.audit.shadowing import Verdict, shadowing
from fwaudit.audit.space import SpaceBuilder
from fwaudit.model.base import make_id
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    Application,
    ApplicationKind,
    PortRange,
    Schedule,
    ServiceGroup,
    ServiceObject,
    UrlCategory,
    UserGroup,
    Zone,
)
from fwaudit.model.policy import Context, Rulebase, SecurityRule, Stage


def ref(kind: str, *names: str) -> tuple[str, ...]:
    """Références aux objets du contexte de test."""
    return tuple(make_id(kind, "t", name) for name in names)


def address(name: str, kind: str, value: str) -> AddressObject:
    return AddressObject.model_validate(
        {"id": make_id("address", "t", name), "name": name, "kind": kind, "value": value}
    )


def service(name: str, protocol: int, first: int, last: int) -> ServiceObject:
    return ServiceObject(
        id=make_id("service", "t", name),
        name=name,
        protocol=protocol,
        destination_ports=(PortRange(start=first, end=last),),
    )


def application(name: str, **fields: Any) -> Application:
    return Application(
        id=make_id("application", "t", name), name=name, vendor_app_id=name, **fields
    )


def rule(name: str, action: str = "allow", **fields: Any) -> SecurityRule:
    data = {"id": make_id("rule", "t", name), "name": name, "action": action, **fields}
    return SecurityRule.model_validate(data)


def context(*rules: SecurityRule, **fields: Any) -> Context:
    """Contexte dont la base contient ``rules``, avec tous les objets cités par les tests."""
    base = Rulebase(id=make_id("rulebase", "t", "security"), name="security", rules=rules)
    values: dict[str, Any] = {
        "id": make_id("context", "t", "vsys1"),
        "name": "vsys1",
        "zones": tuple(Zone(id=ref("zone", n)[0], name=n) for n in ("dmz", "lan", "wan")),
        "addresses": (
            address("lan", "network", "192.0.2.0/24"),
            address("bas", "network", "192.0.2.0/25"),
            address("haut", "network", "192.0.2.128/25"),
            address("autre", "network", "198.51.100.0/24"),
            address("hote", "host", "192.0.2.10"),
            address("nom", "fqdn", "www.example.com"),
        ),
        "address_groups": (AddressGroup(id=ref("address", "vide")[0], name="vide"),),
        "services": (
            service("web", 6, 80, 443),
            service("http", 6, 80, 200),
            service("https", 6, 201, 443),
            service("dns", 17, 53, 53),
        ),
        "service_groups": (ServiceGroup(id=ref("service", "inconnu")[0], name="inconnu"),),
        "applications": (
            application("ssl"),
            application("web-browsing"),
            application("facebook"),
            application("facebook-chat"),
            application(
                "navigation",
                kind=ApplicationKind.GROUP,
                member_ids=ref("application", "ssl", "web-browsing"),
            ),
            application("filtre", kind=ApplicationKind.FILTER),
        ),
        "user_groups": tuple(UserGroup(id=ref("user", n)[0], name=n) for n in ("rh", "it")),
        "url_categories": tuple(
            UrlCategory(id=ref("url", n)[0], name=n) for n in ("jeux", "achats")
        ),
        "schedules": (Schedule(id=ref("schedule", "nuit")[0], name="nuit"),),
        "rulebases": (base,),
    }
    return Context(**{**values, **fields})


def judge(*rules: SecurityRule, **fields: Any) -> Verdict:
    """Conclusion pour la dernière règle."""
    built = context(*rules, **fields)
    verdicts = shadowing(built, SpaceBuilder(ContextIndex(built)))
    assert verdicts is not None
    return verdicts[rules[-1].id]


LAN = {"sources": ref("address", "lan")}
CASES: list[tuple[str, dict[str, Any], dict[str, Any], bool | None]] = [
    ("identiques", {}, {}, True),
    ("zone plus large", {}, {"source_zones": ref("zone", "lan")}, True),
    ("zone plus étroite", {"source_zones": ref("zone", "lan")}, {}, False),
    (
        "autre zone",
        {"destination_zones": ref("zone", "lan")},
        {"destination_zones": ref("zone", "wan")},
        False,
    ),
    ("intra-zone seulement", {"rule_type": "intrazone"}, {}, False),
    (
        "intra-zone couvert par universel",
        {"source_zones": ref("zone", "lan"), "destination_zones": ref("zone", "lan")},
        {"source_zones": ref("zone", "lan"), "rule_type": "intrazone"},
        True,
    ),
    ("inter-zones seulement", {"rule_type": "interzone"}, {}, False),
    ("adresse incluse", LAN, {"sources": ref("address", "hote")}, True),
    ("adresse plus large", {"sources": ref("address", "hote")}, LAN, False),
    (
        "adresse disjointe",
        {"destinations": ref("address", "autre")},
        {"destinations": LAN["sources"]},
        False,
    ),
    (
        "nom de domaine, hôte",
        {"sources": ref("address", "nom")},
        {"sources": ref("address", "hote")},
        None,
    ),
    ("nom de domaine, toute source", {"sources": ref("address", "nom")}, {}, False),
    (
        "même nom de domaine",
        {"sources": ref("address", "nom")},
        {"sources": ref("address", "nom")},
        True,
    ),
    ("groupe vide", LAN, {"sources": ref("address", "vide")}, None),
    (
        "négation de la même adresse",
        {**LAN, "negate_source": True},
        {"sources": ref("address", "hote")},
        False,
    ),
    (
        "négation d'une autre adresse",
        {"sources": ref("address", "autre"), "negate_source": True},
        LAN,
        True,
    ),
    (
        "deux négations",
        {"sources": ref("address", "hote"), "negate_source": True},
        {**LAN, "negate_source": True},
        True,
    ),
    (
        "négation d'un nom",
        {"sources": ref("address", "nom"), "negate_source": True},
        LAN,
        None,
    ),
    (
        "négation sous adresse",
        LAN,
        {"sources": ref("address", "autre"), "negate_source": True},
        False,
    ),
    ("utilisateurs quelconques", {}, {"users": ref("user", "rh")}, True),
    ("utilisateurs restreints", {"users": ref("user", "rh")}, {}, False),
    ("utilisateurs différents", {"users": ref("user", "rh")}, {"users": ref("user", "it")}, None),
    (
        "application d'un groupe",
        {"applications": ref("application", "navigation")},
        {"applications": ref("application", "ssl")},
        True,
    ),
    (
        "application différente",
        {"applications": ref("application", "ssl")},
        {"applications": ref("application", "web-browsing")},
        False,
    ),
    (
        "application parente",
        {"applications": ref("application", "facebook")},
        {"applications": ref("application", "facebook-chat")},
        None,
    ),
    (
        "filtre d'applications",
        {"applications": ref("application", "filtre")},
        {"applications": ref("application", "ssl")},
        None,
    ),
    ("toute application", {"applications": ref("application", "ssl")}, {}, False),
    (
        "service inclus",
        {"services": ref("service", "web")},
        {"services": ref("service", "https")},
        True,
    ),
    (
        "service différent",
        {"services": ref("service", "web")},
        {"services": ref("service", "dns")},
        False,
    ),
    (
        "service non résolu",
        {"services": ref("service", "web")},
        {"services": ref("service", "inconnu")},
        None,
    ),
    ("ports par défaut", {"application_default": True}, {"services": ref("service", "web")}, None),
    (
        "ports par défaut des deux côtés",
        {"application_default": True},
        {"application_default": True, "applications": ref("application", "ssl")},
        True,
    ),
    (
        "catégories d'URL différentes",
        {"url_categories": ref("url", "jeux")},
        {"url_categories": ref("url", "achats")},
        None,
    ),
    ("catégorie d'URL restreinte", {"url_categories": ref("url", "jeux")}, {}, False),
    ("plage horaire restreinte", {"schedule_id": ref("schedule", "nuit")[0]}, {}, False),
    ("plage horaire couverte", {}, {"schedule_id": ref("schedule", "nuit")[0]}, True),
    ("état du poste restreint", {"source_hip": ("conforme",)}, {}, False),
    ("critère non interprété avant", {"unmodeled": ("x",)}, {}, None),
    ("critère non interprété après", {}, {"unmodeled": ("x",)}, None),
    ("règle précédente inactive", {"enabled": False}, {}, False),
]


@pytest.mark.parametrize(
    ("outer", "inner", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_each_dimension(
    outer: dict[str, Any], inner: dict[str, Any], expected: bool | None
) -> None:
    verdict = judge(rule("avant", **outer), rule("après", **inner))
    assert verdict.shadowed is expected
    assert bool(verdict.doubt) is (expected is None)
    if expected:
        assert [r.name for r in verdict.by] == ["avant"]


def test_action_separates_redundant_from_masked() -> None:
    assert judge(rule("a"), rule("b")).same_action is True
    assert judge(rule("a", "deny"), rule("b")).same_action is False
    # Dans le doute, l'action reste connue si toutes les règles en cause ont la même.
    users = {"users": ref("user", "rh")}
    other = {"users": ref("user", "it")}
    assert judge(rule("a", **users), rule("b", **other)).same_action is True
    mixed = judge(rule("a", **users), rule("c", "deny", **users), rule("b", **other))
    assert mixed.shadowed is None and mixed.same_action is None


@pytest.mark.parametrize("side", ["sources", "destinations"])
def test_union_of_addresses(side: str) -> None:
    halves = [rule(n, **{side: ref("address", n)}) for n in ("bas", "haut")]
    far = rule("autre", "deny", **{side: ref("address", "autre")})
    whole = rule("lan", **{side: ref("address", "lan")})
    verdict = judge(halves[0], far, halves[1], whole)
    assert verdict.shadowed is True and verdict.same_action is True
    assert [r.name for r in verdict.by] == ["bas", "haut"]
    assert judge(halves[0], far, whole).shadowed is False
    denied = halves[1].model_copy(update={"action": far.action})
    assert judge(halves[0], denied, whole).same_action is False


def test_union_of_services() -> None:
    parts = [rule(n, services=ref("service", n)) for n in ("http", "dns", "https")]
    verdict = judge(*parts, rule("web", services=ref("service", "web")))
    assert verdict.shadowed is True and [r.name for r in verdict.by] == ["http", "https"]


def test_union_on_two_dimensions_is_not_claimed() -> None:
    first = rule("bas", sources=ref("address", "bas"), services=ref("service", "http"))
    second = rule("haut", sources=ref("address", "haut"), services=ref("service", "https"))
    whole = rule("tout", sources=ref("address", "lan"), services=ref("service", "web"))
    assert judge(first, second, whole).shadowed is False


def test_order_follows_the_stages() -> None:
    """Une pré-règle masque une règle locale, même si les bases sont listées à l'envers."""
    local, pre, default = rule("locale"), rule("pré", "deny"), rule("défaut", "deny")

    def base(name: str, stage: Stage, order: int, item: SecurityRule) -> Rulebase:
        return Rulebase(
            id=make_id("rulebase", "t", name), name=name, stage=stage, order=order, rules=(item,)
        )

    bases = (
        base("locale", Stage.MAIN, 10, local),
        base("pré", Stage.PRE, 0, pre),
        base("défaut", Stage.DEFAULT, 100, default),
    )
    built = context(rulebases=bases)
    verdicts = shadowing(built, SpaceBuilder(ContextIndex(built)))
    assert verdicts is not None
    assert verdicts[local.id].shadowed is True and verdicts[local.id].same_action is False
    assert verdicts[pre.id].shadowed is False
    assert default.id not in verdicts  # les règles par défaut ne sont pas jugées


def test_limits_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    users = [rule(f"r{n}", users=ref("user", "rh")) for n in range(4)]
    last = rule("fin", users=ref("user", "it"))
    monkeypatch.setattr(module, "MAX_COMPARISONS", 2)
    verdict = judge(*users, last)
    assert verdict.shadowed is None and verdict.same_action is None
    assert verdict.doubt is not None and "plus de 2 règles" in verdict.doubt
    halves = [rule(f"b{n}", sources=ref("address", "bas")) for n in range(3)]
    joint = judge(*halves, rule("haut", sources=ref("address", "haut")), rule("x", **LAN))
    assert joint.shadowed is None and joint.doubt == "trop de règles à réunir"
    monkeypatch.setattr(module, "MAX_RULES", 1)
    built = context(rule("a"), rule("b"))
    assert shadowing(built, SpaceBuilder(ContextIndex(built))) is None


def test_ten_thousand_rules_stay_fast() -> None:
    addresses = tuple(address(f"n{i}", "network", f"2001:db8:{i:x}::/48") for i in range(5000))
    rules = [
        rule(f"r{i}", sources=ref("address", f"n{i % 5000}"), services=ref("service", "web"))
        for i in range(10_000)
    ]
    built = context(*rules, addresses=addresses)
    started = time.perf_counter()
    verdicts = shadowing(built, SpaceBuilder(ContextIndex(built)))
    assert time.perf_counter() - started < 20  # une seconde environ, hors machine chargée
    assert verdicts is not None
    assert sum(v.shadowed is True for v in verdicts.values()) == 5000
