"""Comparaison sémantique : états, ouverture de trafic, ordre, action finale, NAT."""

from __future__ import annotations

from typing import Any

import pytest

from fwaudit.conversion.compare import Compared, compare_context, pair_contexts
from fwaudit.conversion.result import RuleComparison, Status
from fwaudit.model.base import make_id
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    PortRange,
    Schedule,
    ServiceObject,
    Zone,
)
from fwaudit.model.policy import (
    Action,
    Context,
    LogSetting,
    MatchScope,
    NatEvaluation,
    NatRule,
    NatRulebase,
    NatType,
    Route,
    Rulebase,
    SecurityRule,
)

NET, HOST, NAME, PUBLIC = "lan", "serveur", "site", "publique"
WEB, DNS = "web", "dns"


def ident(kind: str, side: str, name: str) -> str:
    return make_id(kind, side, name)


class Lab:
    """Fabrique d'un côté de la comparaison ; les identifiants diffèrent d'un côté à l'autre."""

    def __init__(self, side: str) -> None:
        self.side = side

    def addr(self, *names: str) -> tuple[str, ...]:
        return tuple(ident("address", self.side, n) for n in names)

    def svc(self, *names: str) -> tuple[str, ...]:
        return tuple(ident("service", self.side, n) for n in names)

    def zone(self, *names: str) -> tuple[str, ...]:
        return tuple(ident("zone", self.side, n) for n in names)

    def rule(self, name: str, action: Action = Action.ALLOW, **fields: Any) -> SecurityRule:
        return SecurityRule(id=ident("rule", self.side, name), name=name, action=action, **fields)

    def nat(self, name: str, nat_type: NatType = NatType.SOURCE, **fields: Any) -> NatRule:
        ruled = ident("nat_rule", self.side, name)
        return NatRule(id=ruled, name=name, nat_type=nat_type, **fields)

    def base(self, *rules: SecurityRule, name: str = "politique", **fields: Any) -> Rulebase:
        return Rulebase(id=ident("rulebase", self.side, name), name=name, rules=rules, **fields)

    def context(self, *rules: SecurityRule, **fields: Any) -> Context:
        side = self.side

        def address(name: str, kind: AddressKind, value: str) -> AddressObject:
            return AddressObject(id=self.addr(name)[0], name=name, kind=kind, value=value)

        def service(name: str, protocol: int, port: int) -> ServiceObject:
            ports = (PortRange(start=port, end=port),)
            return ServiceObject(
                id=self.svc(name)[0], name=name, protocol=protocol, destination_ports=ports
            )

        content: dict[str, Any] = {
            "id": ident("context", side, "c"),
            "name": "c",
            "zones": tuple(Zone(id=self.zone(z)[0], name=z) for z in ("trust", "dmz")),
            "addresses": (
                address(NET, AddressKind.NETWORK, "192.0.2.0/24"),
                address(HOST, AddressKind.HOST, "192.0.2.10"),
                address(NAME, AddressKind.FQDN, "www.example.com"),
                address(PUBLIC, AddressKind.HOST, "203.0.113.10"),
            ),
            "address_groups": (
                AddressGroup(id=self.addr("dyn")[0], name="dyn", dynamic_filter="'web'"),
                AddressGroup(id=self.addr("autre")[0], name="autre", dynamic_filter="'db'"),
            ),
            "services": (service(WEB, 6, 443), service(DNS, 17, 53)),
            "applications": (
                Application(id=self.addr("ssl")[0], name="ssl", vendor_app_id="ssl"),
                Application(id=self.addr("ftp")[0], name="ftp", vendor_app_id="ftp"),
            ),
            "schedules": (
                Schedule(id=self.addr("nuit")[0], name="nuit"),
                Schedule(id=self.addr("jour")[0], name="jour"),
            ),
            "rulebases": (self.base(*rules),),
        }
        return Context(**{**content, **fields})


A, B = Lab("a"), Lab("b")


def one(before: dict[str, Any], after: dict[str, Any] | None, **kw: Any) -> RuleComparison:
    """Compare une règle « r » suivie d'une autorisation générale."""
    rest = kw.get("rest", True)
    tail = (A.rule("reste"),) if rest else ()
    source = A.context(A.rule("r", **before), *tail)
    written = (B.rule("r", **after),) if after is not None else ()
    target = B.context(*written, *((B.rule("reste"),) if rest else ()))
    return compare_context(source, target).view.rules[0]


CASES: list[tuple[str, dict[str, Any], dict[str, Any] | None, Status, bool]] = [
    ("identique", {"sources": A.addr(NET)}, {"sources": B.addr(NET)}, Status.IDENTICAL, False),
    ("élargie", {"sources": A.addr(HOST)}, {"sources": B.addr(NET)}, Status.WIDENED, True),
    ("restreinte", {"sources": A.addr(NET)}, {"sources": B.addr(HOST)}, Status.RESTRICTED, False),
    ("disjointe", {"sources": A.addr(HOST)}, {"sources": B.addr(PUBLIC)}, Status.WIDENED, True),
    ("service", {"services": A.svc(WEB)}, {"services": "any"}, Status.WIDENED, True),
    ("fqdn", {"sources": A.addr(NAME)}, {"sources": B.addr(NAME)}, Status.IDENTICAL, False),
    ("dynamique", {"sources": A.addr("dyn")}, {"sources": B.addr("dyn")}, Status.IDENTICAL, False),
    (
        "dynamique autre",
        {"sources": A.addr("dyn")},
        {"sources": B.addr("autre")},
        Status.UNVERIFIED,
        True,
    ),
    ("inactive", {}, {"enabled": False}, Status.DISABLED, False),
    ("réactivée", {"enabled": False}, {}, Status.MODIFIED, True),
    ("absente", {}, None, Status.MISSING, False),
    (
        "refus réduit",
        {"action": Action.DENY, "sources": A.addr(NET)},
        {"action": Action.DENY, "sources": B.addr(HOST)},
        Status.RESTRICTED,
        True,
    ),
    (
        "refus élargi",
        {"action": Action.DENY, "sources": A.addr(HOST)},
        {"action": Action.DENY, "sources": B.addr(NET)},
        Status.WIDENED,
        False,
    ),
    ("refus absent", {"action": Action.DENY}, None, Status.MISSING, True),
    (
        "refus inactif",
        {"action": Action.DENY},
        {"action": Action.DENY, "enabled": False},
        Status.DISABLED,
        True,
    ),
    ("refus devenu autorisation", {"action": Action.DENY}, {}, Status.MODIFIED, True),
    ("rejet", {"action": Action.REJECT}, {"action": Action.DENY}, Status.MODIFIED, False),
    ("zone perdue", {"source_zones": A.zone("dmz")}, {}, Status.WIDENED, True),
    ("zone ajoutée", {}, {"source_zones": B.zone("dmz")}, Status.RESTRICTED, False),
    ("toutes zones", {}, {"source_zones": B.zone("trust", "dmz")}, Status.IDENTICAL, False),
    (
        "autre zone",
        {"source_zones": A.zone("trust")},
        {"source_zones": B.zone("dmz")},
        Status.WIDENED,
        True,
    ),
    ("application perdue", {"applications": A.addr("ssl")}, {}, Status.WIDENED, True),
    ("application ajoutée", {}, {"applications": B.addr("ssl")}, Status.RESTRICTED, False),
    (
        "application autre",
        {"applications": A.addr("ssl")},
        {"applications": B.addr("ftp")},
        Status.UNVERIFIED,
        True,
    ),
    ("horaire perdu", {"schedule_id": A.addr("nuit")[0]}, {}, Status.WIDENED, True),
    ("horaire ajouté", {}, {"schedule_id": B.addr("nuit")[0]}, Status.RESTRICTED, False),
    (
        "horaire autre",
        {"schedule_id": A.addr("nuit")[0]},
        {"schedule_id": B.addr("jour")[0]},
        Status.UNVERIFIED,
        True,
    ),
    ("journal perdu", {"log": LogSetting(at_end=True)}, {}, Status.MODIFIED, False),
    (
        "négation égale",
        {"sources": A.addr(NAME), "negate_source": True},
        {"sources": B.addr(NAME), "negate_source": True},
        Status.IDENTICAL,
        False,
    ),
    (
        "négation perdue",
        {"sources": A.addr(NET), "negate_source": True},
        {"sources": B.addr(NET)},
        Status.WIDENED,
        True,
    ),
    (
        "négation opaque",
        {"sources": A.addr(NAME), "negate_source": True},
        {"sources": B.addr(NET)},
        Status.UNVERIFIED,
        True,
    ),
]


@pytest.mark.parametrize(("label", "before", "after", "status", "opens"), CASES)
def test_rule_status(
    label: str, before: dict[str, Any], after: dict[str, Any] | None, status: Status, opens: bool
) -> None:
    row = one({"action": Action.ALLOW, **before}, after and {"action": Action.ALLOW, **after})
    if after == {}:
        row = one({"action": Action.ALLOW, **before}, {"action": Action.ALLOW})
    assert (row.status, row.opens) == (status, opens), (label, row.differences)
    assert bool(row.differences) == (status is not Status.IDENTICAL)


def test_missing_deny_only_matters_before_a_matching_permit() -> None:
    lost = {"action": Action.DENY, "sources": A.addr(HOST), "services": A.svc(DNS)}
    assert one(lost, None).opens
    assert not one(lost, None, rest=False).opens  # le refus final suffit
    negated = {"action": Action.DENY, "sources": A.addr(HOST), "negate_source": True}
    assert one(negated, None).opens


def test_rule_split_on_two_criteria_is_not_declared_identical() -> None:
    source = A.context(A.rule("r", sources=A.addr(HOST, PUBLIC), services=A.svc(WEB, DNS)))
    parts = [
        B.base(B.rule("r", sources=B.addr(HOST), services=B.svc(WEB)), name="un"),
        B.base(
            B.rule("r_2", sources=B.addr(PUBLIC), services=B.svc(DNS)).model_copy(
                update={"name": "r"}
            ),
            name="deux",
        ),
    ]
    row = compare_context(source, B.context(rulebases=tuple(parts))).view.rules[0]
    assert row.status is Status.UNVERIFIED and len(row.targets) == 2


def test_added_rules_except_the_explicit_final_action() -> None:
    source = A.context(A.rule("r"))
    target = B.context(B.rule("r"), B.rule("surprise"), B.rule("fin", Action.DENY))
    rows = compare_context(source, target).view.rules
    assert [(r.status, r.opens) for r in rows] == [
        (Status.IDENTICAL, False),
        (Status.ADDED, True),
    ]


def _features(compared: Compared) -> dict[str, bool]:
    return {n.feature: n.opens for n in compared.notices}


def test_context_notices() -> None:
    allow, deny = A.rule("oui", sources=A.addr(NET)), A.rule("non", Action.DENY)
    kept = (B.rule("non", Action.DENY), B.rule("oui", sources=B.addr(NET)))
    source = A.context(allow, deny)
    assert _features(compare_context(source, B.context(*kept))) == {"policy.order": True}
    assert _features(compare_context(source, None)) == {"context.missing": False}
    # Chaque interface a sa propre access-list : aucun ordre entre elles.
    bases = [
        B.base(r, name=r.name, match_scope=MatchScope.INTERFACE_IN, interface_id=B.zone("dmz")[0])
        for r in kept
    ]
    assert not _features(compare_context(source, B.context(rulebases=tuple(bases))))
    # Zones ou adresses disjointes : l'inversion est sans effet.
    apart = (
        B.rule("non", Action.DENY, source_zones=B.zone("dmz")),
        B.rule("oui", sources=B.addr(NET), source_zones=B.zone("trust")),
    )
    assert "policy.order" not in _features(compare_context(source, B.context(*apart)))

    open_base = B.base(name="ouverte", implicit_action=Action.ALLOW)
    opened = compare_context(A.context(), B.context(rulebases=(open_base,)))
    assert _features(opened) == {"policy.final_action": True}
    was_open = A.context(rulebases=(A.base(name="ouverte", implicit_action=Action.ALLOW),))
    assert _features(compare_context(was_open, B.context())) == {"policy.final_action": False}
    assert not _features(compare_context(was_open, B.context(B.rule("tout"))))


def test_missing_routes_are_listed() -> None:
    route = Route(
        id=make_id("route", "a", "d"), name="défaut", destination="0.0.0.0/0", gateway="192.0.2.1"
    )
    compared = compare_context(A.context(routes=(route,)), B.context())
    assert compared.view.notes == ("Route vers 0.0.0.0/0 absente.",)
    assert not _features(compare_context(A.context(routes=(route,)), B.context(routes=(route,))))


def _nat(lab: Lab, *rules: NatRule) -> Context:
    base = NatRulebase(
        id=ident("nat_rulebase", lab.side, "nat"),
        name="nat",
        evaluation=NatEvaluation.BEFORE_POLICY,
        rules=rules,
    )
    return lab.context(nat_rulebases=(base,))


def _publish(lab: Lab, name: str, **fields: Any) -> NatRule:
    wanted: dict[str, Any] = {
        "original_destinations": lab.addr(PUBLIC),
        "translated_destination_id": lab.addr(HOST)[0],
        **fields,
    }
    return lab.nat(name, NatType.DESTINATION, **wanted)


def test_nat_rules_are_matched_by_name_then_by_content() -> None:
    masked = {"original_sources": A.addr(NET), "translated_source_id": A.addr(PUBLIC)[0]}
    source = _nat(A, _publish(A, "publier"), A.nat("sortie", **masked), A.nat("perdue", **masked))
    target = _nat(
        B,
        _publish(B, "manuel #1"),
        B.nat("sortie", original_sources=B.addr(NET), translated_source_id=B.addr(HOST)[0]),
        B.nat("inconnue", original_sources=B.addr(HOST)),
    )
    rows = compare_context(source, target).view.nat_rules
    assert [r.status for r in rows] == [
        Status.IDENTICAL,
        Status.MODIFIED,
        Status.MISSING,
        Status.ADDED,
    ]
    assert rows[1].differences == ("Source traduite : différente de l'original",)
    assert not any(r.opens for r in rows)


def test_nat_details() -> None:
    port = {"original_services": A.svc(WEB), "translated_service_id": A.svc(DNS)[0]}
    source = _nat(A, _publish(A, "n", **port))
    row = compare_context(source, _nat(B, _publish(B, "n"))).view.nat_rules[0]
    assert row.status is Status.WIDENED and "Service traduit" in " ".join(row.differences)
    off = compare_context(_nat(A, _publish(A, "n")), _nat(B, _publish(B, "n", enabled=False)))
    assert off.view.nat_rules[0].status is Status.DISABLED
    on = compare_context(_nat(A, _publish(A, "n", enabled=False)), _nat(B, _publish(B, "n")))
    assert on.view.nat_rules[0].status is Status.MODIFIED
    # Une exemption (adresse traduite en elle-même) équivaut à l'absence de traduction.
    same = B.nat("n", original_sources=B.addr(NET), translated_source_id=B.addr(NET)[0])
    exempt = compare_context(_nat(A, A.nat("n", original_sources=A.addr(NET))), _nat(B, same))
    assert exempt.view.nat_rules[0].status is Status.IDENTICAL


def test_long_lists_are_shortened() -> None:
    many = tuple(
        AddressObject(
            id=make_id("address", "m", str(n)),
            name=f"h{n}",
            kind=AddressKind.HOST,
            value=f"192.0.2.{n}",
        )
        for n in range(60)
    )
    context = A.context(addresses=many, rulebases=())
    rule = A.rule("r", sources=tuple(a.id for a in many))
    full = context.model_copy(update={"rulebases": (A.base(rule),)})
    view = compare_context(full, None).view.rules[0].source
    assert view is not None
    values = dict(view.cells)["Sources"]
    assert len(values) == 41 and values[-1] == "… et 20 autre(s)"


def test_contexts_are_paired_by_name_then_by_rules() -> None:
    def named(lab: Lab, name: str, *rules: SecurityRule) -> Context:
        changed = {"id": ident("context", lab.side, name), "name": name}
        return lab.context(*rules).model_copy(update=changed)

    root, client = named(A, "root", A.rule("a")), named(A, "client-a", A.rule("b"))
    targets = [
        named(B, "default"),
        named(B, "fw-client-a", B.rule("a")),
        named(B, "x", B.rule("a")),
    ]
    pairs = pair_contexts([root, client], targets)
    assert [(s.name, t.name if t else None) for s, t in pairs] == [
        ("root", "x"),
        ("client-a", "fw-client-a"),
    ]
    assert pair_contexts([root], []) == [(root, None)]
