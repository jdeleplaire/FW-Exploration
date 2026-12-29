"""Adaptation d'un NIR étranger avant rendu : noms, objets sans équivalent, familles d'adresses."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from fwaudit.conversion.engine import isolate
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument, iter_elements
from fwaudit.model.objects import AddressGroup, ServiceGroup
from fwaudit.model.policy import Action, NatRule, SecurityRule
from fwaudit.model.report import Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.foreign import _Localizer, clean_name, distinct, localize
from fwaudit.renderers.fortinet.renderer import TRAITS as FORTIOS
from fwaudit.renderers.paloalto.renderer import TRAITS as PANOS
from fwaudit.renderers.registry import get_renderer

from ..parsers.cisco.helpers import request

FIXTURES = Path("tests/fixtures/synthetic/parsers")
ASA = """hostname fw-lab
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 192.0.2.1 255.255.255.0
object network serveur
 host 192.0.2.10
object-group network mixte
 network-object host 192.0.2.10
 network-object host 2001:db8::10
object-group service melange
 service-object tcp destination eq https
 service-object icmp echo
object-group service ping-seul
 service-object icmp echo
"""


def asa(*entries: str) -> NirDocument:
    """Configuration ASA minimale et ses entrées d'access-list."""
    lines = [f"access-list entree extended {entry}" for entry in entries]
    text = "\n".join([ASA.rstrip(), *lines, "access-group entree in interface outside", ""])
    data = text.encode()
    return detect_parser(data).parse(request(data, "asa.txt")).document


def rules(document: NirDocument) -> list[SecurityRule]:
    return [r for r in iter_elements(document) if isinstance(r, SecurityRule)]


def test_native_document_is_untouched() -> None:
    document = asa("permit ip any any")
    localized = localize(document, replace(PANOS, vendor=Vendor.CISCO))
    assert localized.document is document and not localized.issues and not localized.renamed


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("srv-web", "srv-web"),
        ("Réseaux sociaux", "Reseaux sociaux"),
        ("192.0.2.0/24", "192.0.2.0_24"),
        ("any", "x-any"),
        ("_interne", "x-_interne"),
        ("  ", "sans-nom"),
        ("日本", "sans-nom"),
        ("a" * 80, "a" * 63),
    ],
)
def test_clean_name_for_panos(name: str, expected: str) -> None:
    assert clean_name(name, PANOS, 63) == expected


def test_distinct_ignores_case_and_keeps_the_limit() -> None:
    assert distinct("web", {"dns"}, 10) == "web"
    assert distinct("Web", {"web", "web_2"}, 10) == "Web_3"
    assert distinct("abcdef", {"abcdef"}, 6) == "abcd_2"


def test_duplicate_names_no_longer_share_a_definition() -> None:
    """Deux objets de même nom (deux répertoires Junos) restaient confondus après conversion."""
    data = (FIXTURES / "juniper/srx.set").read_bytes()
    document = detect_parser(data).parse(request(data, "srx.set")).document
    adapted = localize(document, PANOS)
    names = [a.name for c in adapted.document.contexts() for a in c.addresses]
    assert len({n.casefold() for n in names}) == len(names)
    assert any(before == "srv-web" for before, _ in adapted.renamed.values())
    warning = next(i for i in adapted.issues if i.feature == "object.names")
    assert "« srv-web » devient « srv-web_2 »" in warning.explanation


def test_unsupported_objects_leave_groups_and_rules() -> None:
    document = asa(
        "permit object-group melange any object serveur",
        "permit object-group ping-seul any object serveur",
        "deny object-group melange any object serveur",
        "deny object-group ping-seul any object serveur inactive",
    )
    adapted = localize(document, PANOS)
    allow, lost, deny, off = rules(adapted.document)
    assert allow.enabled and allow.action is Action.ALLOW
    assert not lost.enabled and lost.services == "any"
    assert deny.enabled and not off.enabled
    groups = [g for g in iter_elements(adapted.document) if isinstance(g, ServiceGroup)]
    assert all(g.member_ids for g in groups)
    found = {i.element_id: (i.feature, i.severity) for i in adapted.issues if i.element_id}
    assert found[allow.id] == ("policy.reduced", Severity.LOSS)
    assert found[lost.id] == ("policy.unsupported", Severity.BLOCKING)
    assert found[deny.id] == ("policy.reduced", Severity.BLOCKING)
    assert found[off.id] == ("policy.unsupported", Severity.BLOCKING)


def test_reduced_negated_criterion_disables_the_rule() -> None:
    """Retirer un membre d'une liste niée élargirait la règle : elle est écrite inactive."""
    data = (FIXTURES / "checkpoint/management_export.json").read_bytes()
    document = detect_parser(data).parse(request(data, "x.json")).document
    dynamic = next(
        g for g in iter_elements(document) if isinstance(g, AddressGroup) and g.dynamic_filter
    )
    context = next(c for c in document.contexts() if dynamic.id in {g.id for g in c.address_groups})
    rule = next(r for b in context.rulebases for r in b.rules if r.enabled)
    static = next(a.id for a in context.addresses)
    changed = rule.model_copy(update={"sources": (static, dynamic.id), "negate_source": True})
    adapted = _Localizer(context, PANOS, [], {})
    adapted.run()
    assert not adapted._security_rule(changed).enabled


def test_mixed_family_groups_are_split_for_fortios() -> None:
    document = asa("permit ip any object-group mixte")
    adapted = localize(document, FORTIOS)
    groups = [g for g in iter_elements(adapted.document) if isinstance(g, AddressGroup)]
    assert [g.name for g in groups] == ["mixte", "mixte_v6"]
    assert all(len(g.member_ids) == 1 for g in groups)
    (rule,) = rules(adapted.document)
    assert rule.destinations == tuple(g.id for g in groups)
    text = get_renderer(Vendor.FORTINET).render(document).text
    assert 'set dstaddr "mixte"' in text and 'set dstaddr6 "mixte_v6"' in text


def test_nat_rule_with_an_unsupported_object_is_disabled() -> None:
    data = (FIXTURES / "cisco/fmc_export.json").read_bytes()
    document = detect_parser(data).parse(request(data, "fmc.json")).document
    single, _ = isolate(document, document.devices[0].id)
    context = single.devices[0].contexts[0]
    dynamic = next(g for g in context.address_groups if g.dynamic_filter is not None)
    adapted = _Localizer(context, PANOS, [], {})
    adapted.run()
    nat = next(r for b in context.nat_rulebases for r in b.rules)
    changed: NatRule = nat.model_copy(
        update={"enabled": True, "translated_source_id": dynamic.id, "original_sources": "any"}
    )
    result = adapted._nat_rule(changed)
    assert not result.enabled and result.translated_source_id is None
    assert adapted.issues[-1].feature == "nat.unsupported"


def test_report_cites_the_original_names() -> None:
    result = get_renderer(Vendor.PALOALTO).render(
        asa("permit object-group ping-seul any object serveur")
    )
    issue = next(i for i in result.report.issues if i.feature == "policy.unsupported")
    assert "« entree #1 »" in issue.explanation
    assert 'name="entree _1"' in result.text
