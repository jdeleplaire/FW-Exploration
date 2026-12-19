"""Tests du document NIR : intégrité, résolution, sérialisation, équivalence, schéma, migrations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from pydantic import ValidationError

from fwaudit.model import document as doc_module
from fwaudit.model.addresses import from_host, from_network
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import (
    NIR_VERSION,
    NirDocument,
    from_json,
    json_schema_text,
    migrate,
    to_json,
)
from fwaudit.model.equivalence import nir_equivalent, normalized
from fwaudit.model.index import ContextIndex, NirReferenceError
from fwaudit.model.objects import AddressGroup, AddressKind, AddressObject, ServiceObject
from fwaudit.model.policy import Action, Context, Device, Rulebase, SecurityRule
from fwaudit.model.services import ports_service
from tests.unit.model.strategies import META, SCOPE, address_object, documents

SCHEMA_FILE = Path(__file__).resolve().parents[3] / "docs" / "nir" / f"schema-{NIR_VERSION}.json"


def _document(context: Context) -> NirDocument:
    device = Device(
        id=make_id("device", "", "fw"), name="fw", vendor=Vendor.FORTINET, contexts=(context,)
    )
    return NirDocument(meta=META, devices=(device,))


def _context(**fields: object) -> Context:
    return Context(id=make_id("context", "", SCOPE), name=SCOPE, **fields)  # type: ignore[arg-type]


def _rule(**fields: object) -> SecurityRule:
    return SecurityRule(id=make_id("rule", SCOPE, "r"), name="r", action=Action.ALLOW, **fields)  # type: ignore[arg-type]


@settings(max_examples=60)
@given(documents())
def test_json_round_trip(document: NirDocument) -> None:
    """Sérialisation canonique : aller-retour exact et texte stable."""
    text = to_json(document)
    restored = from_json(text)
    assert restored == document
    assert to_json(restored) == text
    assert nir_equivalent(document, restored)


@settings(max_examples=60)
@given(documents())
def test_equivalence_ignores_presentation(document: NirDocument) -> None:
    """Ordre des objets et des membres, casse des noms et source_ref ne comptent pas."""
    data = json.loads(to_json(document))
    context = data["devices"][0]["contexts"][0]
    context["addresses"].reverse()
    for obj in context["addresses"]:
        obj["name"] = obj["name"].upper()
        obj["source_ref"] = None
    for group in context["address_groups"]:
        group["member_ids"].reverse()
    data["meta"]["parser_version"] = "autre"
    assert nir_equivalent(document, NirDocument.model_validate(data))


@settings(max_examples=40)
@given(documents())
def test_rule_order_is_significant(document: NirDocument) -> None:
    """Inverser deux règles d'actions différentes change la sémantique."""
    data = json.loads(to_json(document))
    rules = data["devices"][0]["contexts"][0]["rulebases"][0]["rules"]
    rules.append(
        {
            **rules[0],
            "id": make_id("rule", SCOPE, "extra"),
            "name": "extra",
            "action": "deny" if rules[0]["action"] != "deny" else "allow",
        }
    )
    first = NirDocument.model_validate(data)
    rules[0], rules[-1] = rules[-1], rules[0]
    assert not nir_equivalent(first, NirDocument.model_validate(data))


@settings(max_examples=40)
@given(documents())
def test_group_resolution_is_union_of_members(document: NirDocument) -> None:
    """Un groupe désigne la réunion de ses membres (résolution récursive)."""
    context = next(document.contexts())
    index = ContextIndex(context)
    for group in context.address_groups:
        expected = index.resolve_addresses(group.member_ids)
        assert index.resolve_addresses((group.id,)) == expected
    for service_group in context.service_groups:
        members = index.resolve_services(service_group.member_ids)
        assert index.resolve_services((service_group.id,)).same_as(members)


def test_equivalent_address_representations() -> None:
    """Un réseau et la plage équivalente sont sémantiquement identiques."""
    ident = make_id("address", SCOPE, "net")
    as_network = AddressObject(id=ident, name="net", kind=AddressKind.NETWORK, value="192.0.2.0/24")
    as_range = AddressObject(
        id=ident, name="NET", kind=AddressKind.RANGE, value="192.0.2.0", value_end="192.0.2.255"
    )
    left = _document(_context(addresses=(as_network,)))
    right = _document(_context(addresses=(as_range,)))
    assert nir_equivalent(left, right)
    assert normalized(left) == normalized(right)


def test_integrity_errors() -> None:
    """Références pendantes, de mauvais type, doublons et cycles sont refusés à la construction."""
    host = address_object(0, 1, AddressKind.HOST)
    service = ServiceObject(id=make_id("service", SCOPE, "s"), name="s", protocol=6)
    dangling = Rulebase(
        id=make_id("rulebase", SCOPE, "m"),
        name="m",
        rules=(_rule(sources=(make_id("address", SCOPE, "absent"),)),),
    )
    wrong_type = Rulebase(
        id=make_id("rulebase", SCOPE, "m"), name="m", rules=(_rule(sources=(service.id,)),)
    )
    a_id, b_id = make_id("address_group", SCOPE, "a"), make_id("address_group", SCOPE, "b")
    cycle = (
        AddressGroup(id=a_id, name="a", member_ids=(b_id,)),
        AddressGroup(id=b_id, name="b", member_ids=(a_id,)),
    )
    cases = [
        (_context(addresses=(host,), rulebases=(dangling,)), "introuvable"),
        (_context(services=(service,), rulebases=(wrong_type,)), "introuvable"),
        (_context(addresses=(host, host)), "dupliqué"),
        (_context(address_groups=cycle), "cycle"),
    ]
    for context, message in cases:
        with pytest.raises(ValidationError, match=message):
            _document(context)


def test_resolution_errors_and_specials() -> None:
    """Résolution : « any », groupe dynamique opaque, référence inconnue, cycle."""
    host = address_object(0, 1, AddressKind.HOST)
    dynamic = AddressGroup(
        id=make_id("address_group", SCOPE, "dyn"), name="dyn", dynamic_filter="'tag-web'"
    )
    web = ServiceObject(
        id=make_id("service", SCOPE, "web"),
        name="web",
        protocol=6,
        destination_ports=({"start": 443, "end": 443},),
    )  # type: ignore[arg-type]
    index = ContextIndex(_context(addresses=(host,), address_groups=(dynamic,), services=(web,)))
    assert index.resolve_addresses("any").is_any
    assert index.resolve_addresses((host.id,)) == from_host("192.0.2.1")
    assert index.resolve_addresses((dynamic.id,)).opaque == frozenset({f"dynamic:{dynamic.id}"})
    assert index.resolve_services((web.id,)).same_as(ports_service(6, (443, 443)))
    assert index.resolve_services("any").issubset(index.resolve_services("any"))
    with pytest.raises(NirReferenceError, match="introuvable"):
        index.resolve_addresses((make_id("address", SCOPE, "x"),))
    a_id, b_id = make_id("address_group", SCOPE, "a"), make_id("address_group", SCOPE, "b")
    looped = ContextIndex(
        _context(
            address_groups=(
                AddressGroup(id=a_id, name="a", member_ids=(b_id,)),
                AddressGroup(id=b_id, name="b", member_ids=(a_id,)),
            )
        )
    )
    with pytest.raises(NirReferenceError, match="cycle"):
        looped.resolve_addresses((a_id,))
    assert from_network("192.0.2.0/24").issubset(index.resolve_addresses("any"))


def test_json_schema_is_exported_and_up_to_date() -> None:
    """Le schéma JSON versionné est présent dans docs/nir et à jour (régénérer sinon)."""
    assert SCHEMA_FILE.read_text(encoding="utf-8") == json_schema_text(), (
        "Schéma NIR obsolète : exécuter « fwaudit export-nir-schema »"
    )
    schema = json.loads(json_schema_text())
    assert schema["$id"] == f"urn:fwaudit:nir:{NIR_VERSION}"


def test_migrations(monkeypatch: pytest.MonkeyPatch) -> None:
    """Chaîne de migrations : version courante inchangée, ancienne migrée, inconnue refusée."""
    assert migrate({"nir_version": NIR_VERSION}) == {"nir_version": NIR_VERSION}
    monkeypatch.setitem(
        doc_module.MIGRATIONS, "0.9.0", (NIR_VERSION, lambda data: {**data, "migrated": True})
    )
    assert migrate({"nir_version": "0.9.0"}) == {"nir_version": NIR_VERSION, "migrated": True}
    for bad in ({"nir_version": "0.1.0"}, {}):
        with pytest.raises(ValueError, match="non prise en charge"):
            migrate(bad)
    monkeypatch.setitem(doc_module.MIGRATIONS, "0.8.0", ("0.8.0", lambda data: data))
    with pytest.raises(ValueError, match="non prise en charge"):
        migrate({"nir_version": "0.8.0"})
    with pytest.raises(ValueError, match="objet JSON"):
        from_json("[]")
