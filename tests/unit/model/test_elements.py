"""Tests de validation des éléments du NIR (objets, politique, rapport, identifiants)."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from pydantic import ValidationError

from fwaudit.model.base import make_id
from fwaudit.model.index import ContextIndex
from fwaudit.model.objects import (
    AddressGroup,
    AddressKind,
    AddressObject,
    Application,
    Interface,
    PortRange,
    ServiceObject,
    Zone,
)
from fwaudit.model.policy import (
    Action,
    AdminAccess,
    AdminService,
    Context,
    MatchScope,
    Route,
    Rulebase,
    SecurityRule,
)
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.model.services import icmp_service, ports_service, protocol_service

S = "ctx"


def ident(kind: str, name: str) -> str:
    """Identifiant de test."""
    return make_id(kind, S, name)


def test_make_id_is_deterministic() -> None:
    """Même entrée, même identifiant ; type mal formé refusé."""
    assert make_id("address", S, "web") == make_id("address", S, "web")
    assert make_id("address", S, "web") != make_id("address", S, "Web")
    with pytest.raises(ValueError, match="type d'élément"):
        make_id("Address", S, "web")


INVALID: list[Callable[[], object]] = [
    lambda: AddressObject(id=ident("address", "a"), name="a", kind=AddressKind.ANY, value="x"),
    lambda: AddressObject(id=ident("address", "a"), name="a", kind=AddressKind.HOST),
    lambda: AddressObject(
        id=ident("address", "a"), name="a", kind=AddressKind.HOST, value="192.0.2.1", value_end="x"
    ),
    lambda: AddressObject(id=ident("address", "a"), name="a", kind=AddressKind.RANGE, value="x"),
    lambda: AddressGroup(
        id=ident("address_group", "g"),
        name="g",
        member_ids=(ident("address", "a"),),
        dynamic_filter="tag",
    ),
    lambda: PortRange(start=10, end=5),
    lambda: ServiceObject(
        id=ident("service", "s"),
        name="s",
        protocol=1,
        destination_ports=(PortRange(start=1, end=1),),
    ),
    lambda: ServiceObject(id=ident("service", "s"), name="s", protocol=6, icmp_type=8),
    lambda: Interface(id=ident("interface", "i"), name="i", addresses=("not-an-ip",)),
    lambda: SecurityRule(id=ident("rule", "r"), name="r", action=Action.ALLOW, sources=()),
    lambda: Rulebase(id=ident("rulebase", "b"), name="b", match_scope=MatchScope.INTERFACE_IN),
    lambda: Rulebase(id=ident("rulebase", "b"), name="b", interface_id=ident("interface", "i")),
    lambda: Route(id=ident("route", "r"), name="r", destination="192.0.2.1/24"),
    lambda: Route(id=ident("route", "r"), name="r", destination="192.0.2.0/24", gateway="x"),
    lambda: AddressObject(id="bad id", name="a", kind=AddressKind.ANY),
    lambda: AddressObject(
        id=ident("address", "a"), name="a", kind=AddressKind.ANY, vendor_extensions={"x": 1}
    ),
    lambda: AddressObject(id=ident("address", "a"), name="a", kind=AddressKind.ANY, extra=1),
]


@pytest.mark.parametrize("build", INVALID)
def test_invalid_elements_are_rejected(build: Callable[[], object]) -> None:
    """Chaque incohérence est refusée à la construction (jamais de correction silencieuse)."""
    with pytest.raises(ValidationError):
        build()


def test_service_objects_map_to_sets() -> None:
    """Objets services : ports, ICMP, autre protocole, produit source x destination."""
    tcp = ServiceObject(
        id=ident("service", "t"),
        name="t",
        protocol=6,
        source_ports=(PortRange(start=1024, end=65535),),
        destination_ports=(PortRange(start=80, end=80), PortRange(start=443, end=443)),
    )
    expected = ports_service(6, (80, 80), (1024, 65535)).union(
        ports_service(6, (443, 443), (1024, 65535))
    )
    assert tcp.to_set().same_as(expected)
    ping = ServiceObject(id=ident("service", "p"), name="p", protocol=1, icmp_type=8, icmp_code=0)
    assert ping.to_set().same_as(icmp_service(1, 8, 0))
    gre = ServiceObject(id=ident("service", "g"), name="g", protocol=47)
    assert gre.to_set().same_as(protocol_service(47))


def test_context_reference_kinds() -> None:
    """Interfaces, zones, routes, applications, administration : références vérifiées."""
    iface = Interface(
        id=ident("interface", "eth0"),
        name="eth0",
        addresses=("192.0.2.1/24",),
        zone_id=ident("zone", "trust"),
    )
    zone = Zone(id=ident("zone", "trust"), name="trust", interface_ids=(iface.id,))
    route = Route(
        id=ident("route", "default"),
        name="default",
        destination="0.0.0.0/0",
        gateway="192.0.2.254",
        interface_id=iface.id,
    )
    app = Application(
        id=ident("application", "ssl"),
        name="ssl",
        vendor_app_id="ssl",
        service_ids=(ident("service", "absent"),),
    )
    admin = AdminAccess(
        id=ident("admin", "admin"),
        name="admin",
        services=(AdminService(interface_id=ident("interface", "absent"), protocols=("ssh",)),),
    )
    scoped = Rulebase(
        id=ident("rulebase", "in"),
        name="in",
        match_scope=MatchScope.INTERFACE_IN,
        interface_id=iface.id,
    )
    context = Context(
        id=ident("context", "c"),
        name="c",
        interfaces=(iface,),
        zones=(zone,),
        routes=(route,),
        applications=(app,),
        admin_access=admin,
        rulebases=(scoped,),
    )
    problems = ContextIndex(context).problems()
    assert len(problems) == 2
    assert all("absent" not in p or "introuvable" in p for p in problems)


def test_conversion_report() -> None:
    """Rapport immuable ; un point bloquant rend la conversion incomplète."""
    report = ConversionReport()
    assert not report.incomplete
    warning = ConversionIssue(feature="application", severity=Severity.WARNING, explanation="x")
    report = report.with_issue(warning)
    assert not report.incomplete
    blocking = ConversionIssue(
        element_id=ident("rule", "r"),
        feature="nat.bidirectional",
        severity=Severity.BLOCKING,
        explanation="non pris en charge par la cible",
        proposed_action="scinder la règle",
    )
    assert report.with_issue(blocking).incomplete
    assert len(report.issues) == 1
