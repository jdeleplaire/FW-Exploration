"""Renderer Check Point : aller-retour, robustesse et documents d'autres constructeurs."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from fwaudit.core.errors import FwauditError, ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.model.policy import Action, LogSetting, Rulebase
from fwaudit.model.report import Severity
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.checkpoint import CheckpointRenderer
from fwaudit.renderers.fortinet import FortiosRenderer
from fwaudit.renderers.paloalto import PanosRenderer
from fwaudit.renderers.registry import get_renderer
from tests.unit.model.strategies import META, documents
from tests.unit.parsers.checkpoint.helpers import (
    FIXTURES,
    device_named,
    export,
    features,
    host,
    layer,
    obj,
    package,
    parse,
    render,
    request,
    rule,
    rules_of,
)
from tests.unit.renderers.test_paloalto_renderer import foreign_document

VENDORS = FIXTURES.parent
FOREIGN = sorted(
    p
    for name in ("paloalto", "fortinet", "juniper")
    for p in (VENDORS / name).iterdir()
    if p.is_file()
)
MANAGEMENT: dict[str, Any] = json.loads((FIXTURES / "management_export.json").read_bytes())


@pytest.mark.parametrize("path", sorted(FIXTURES.iterdir()), ids=lambda p: p.stem)
def test_round_trip(path: Path) -> None:
    """Natif → NIR → natif → NIR : équivalent, et rendu stable."""
    data = path.read_bytes()
    first = detect_parser(data).parse(request(data)).document
    text = render(first).text
    second = detect_parser(text.encode()).parse(request(text.encode())).document
    assert nir_equivalent(first, second)
    assert render(second).text == text


def test_export_keeps_what_was_read() -> None:
    """Couches, sections, règles parentes et non installées se retrouvent dans l'export."""
    rendered = json.loads(render(parse(MANAGEMENT).document).text)
    layers = {item["name"]: item for item in rendered["access-rulebases"]}
    assert set(layers) == {
        "Network",
        "Application",
        "Couche Web",
        "Couche Admin",
        "Couche inutilisée",
    }
    original = next(b for b in MANAGEMENT["access-rulebases"] if b["name"] == "Network")

    def flat(items: list[dict[str, Any]]) -> list[tuple[str, str]]:
        found = []
        for item in items:
            nested = item.get("rulebase")
            rows = nested if nested is not None else [item]
            title = item["name"] if nested is not None else ""
            found.extend((title, row["uid"]) for row in rows)
        return found

    assert flat(layers["Network"]["rulebase"]) == flat(original["rulebase"])
    uids = {item["uid"] for item in rendered["objects"]}
    constants = {"CpmiAnyObject", "Global", "RulebaseAction", "Track"}
    assert {o["uid"] for o in MANAGEMENT["objects"] if o["type"] not in constants} <= uids


def _replace_rule(document: NirDocument, device_name: str, name: str, **update: Any) -> NirDocument:
    """Copie du document où une règle d'une passerelle est modifiée."""
    device = device_named(document, device_name)
    context = device.contexts[0]
    bases = tuple(
        base.model_copy(
            update={
                "rules": tuple(
                    r.model_copy(update=update) if r.name == name else r for r in base.rules
                )
            }
        )
        for base in context.rulebases
    )
    changed = device.model_copy(
        update={"contexts": (context.model_copy(update={"rulebases": bases}),)}
    )
    return document.model_copy(
        update={"devices": tuple(changed if d.id == device.id else d for d in document.devices)}
    )


def test_hardened_rule_is_exported() -> None:
    """Durcissement d'une règle : journalisation activée, action changée."""
    document = parse(MANAGEMENT).document
    for name in ("gw-siege", "gw-agence"):
        document = _replace_rule(
            document, name, "Tout autoriser", log=LogSetting(at_end=True), action=Action.DENY
        )
    result = render(document)
    assert "rule.diverging" not in features(result)
    again = device_named(parse(result.text.encode()).document, "gw-siege")
    found = next(r for r in again.contexts[0].rulebases[0].rules if r.name == "Tout autoriser")
    assert found.log.at_end and found.action is Action.DENY


def test_change_for_a_single_gateway_is_blocking() -> None:
    """Une couche est commune à ses passerelles : elle ne peut pas porter deux versions."""
    document = _replace_rule(parse(MANAGEMENT).document, "gw-siege", "Zones", enabled=False)
    issues = render(document).report.issues
    assert [i.severity for i in issues if i.feature == "rule.diverging"] == [Severity.BLOCKING]


def test_modified_inline_rule_uses_its_new_columns() -> None:
    inline = rule("parent", action="Apply Layer", inline_layer="l-Inline", source=["u-h"])
    value = export(inline, objects=(host("h", 1),))
    value["layers"].append(layer("Inline", rule("enfant")))
    document = parse(value).document
    kept = json.loads(render(document).text)["access-rulebases"]
    child = next(b for b in kept if b["name"] == "Inline")["rulebase"][0]
    assert "source" not in child  # colonnes propres, sans celles de la règle parente
    changed = _replace_rule(document, document.devices[0].name, "enfant", enabled=False)
    written = json.loads(render(changed).text)["access-rulebases"]
    child = next(b for b in written if b["name"] == "Inline")["rulebase"][0]
    assert child["source"] == ["u-h"] and child["enabled"] is False


def test_diverging_objects_are_blocking() -> None:
    document = parse(MANAGEMENT).document
    device = device_named(document, "gw-siege")
    context = device.contexts[0]
    addresses = tuple(
        a.model_copy(update={"comment": "modifié"}) if a.name == "net-lan" else a
        for a in context.addresses
    )
    changed = device.model_copy(
        update={"contexts": (context.model_copy(update={"addresses": addresses}),)}
    )
    devices = tuple(changed if d.id == device.id else d for d in document.devices)
    assert "object.diverging" in features(render(document.model_copy(update={"devices": devices})))


def test_implicit_action_change_is_exported() -> None:
    document = parse(export(rule("r1"), packages=[package("P", "Network")])).document
    context = document.devices[0].contexts[0]
    base = context.rulebases[0].model_copy(update={"implicit_action": Action.ALLOW})
    device = document.devices[0].model_copy(
        update={"contexts": (context.model_copy(update={"rulebases": (base,)}),)}
    )
    text = render(document.model_copy(update={"devices": (device,)})).text
    assert parse(text.encode()).document.devices[0].contexts[0].rulebases[0].implicit_action is (
        Action.ALLOW
    )


# --- Conversions -------------------------------------------------------------------------------


def test_foreign_document_renders_and_reports() -> None:
    result = render(foreign_document())
    assert {"unparsed", "system"} <= features(result)
    assert (result.filename, result.media_type) == ("checkpoint-policy.json", "application/json")
    document = parse(result.text.encode()).document
    assert document.devices[0].name == "fw-convert"
    assert [r.name for r in document.devices[0].contexts[0].rulebases[0].rules] == ["r1"]


@pytest.mark.parametrize("path", FOREIGN, ids=lambda p: p.stem)
def test_other_vendors_convert_through_the_nir(path: Path) -> None:
    """PAN-OS ou FortiOS → NIR → Check Point : relisible, aucune règle perdue."""
    data = path.read_bytes()
    source = detect_parser(data).parse(request(data, path.name)).document
    document = parse(render(source).text.encode()).document

    def count(value: NirDocument) -> int:
        contexts = [c for d in value.devices for c in d.contexts]
        return sum(len(base.rules) for c in contexts for base in c.rulebases)

    assert count(document) == count(source)


@pytest.mark.parametrize("renderer", [PanosRenderer(), FortiosRenderer()], ids=lambda r: r.name)
def test_layers_are_blocking_for_other_vendors(renderer: PanosRenderer | FortiosRenderer) -> None:
    """Couches ordonnées et critères approchés : jamais convertis en silence."""
    result = renderer.render(parse(MANAGEMENT).document)
    blocking = {i.feature for i in result.report.issues if i.severity is Severity.BLOCKING}
    assert {"policy.ordered_layers", "policy.approximated"} <= blocking


@settings(deadline=3000, max_examples=60, suppress_health_check=[HealthCheck.too_slow])
@given(documents())
def test_generated_documents_render_to_readable_exports(document: NirDocument) -> None:
    assert parse(render(document).text.encode()).document.devices


def test_repeated_names_are_reported() -> None:
    document = foreign_document()
    context = document.devices[0].contexts[0]
    twin = context.addresses[0].model_copy(update={"id": "address-" + "a" * 24})
    context = context.model_copy(update={"addresses": (*context.addresses, twin)})
    device = document.devices[0].model_copy(update={"contexts": (context,)})
    assert "object.names" in features(render(document.model_copy(update={"devices": (device,)})))


# --- Robustesse --------------------------------------------------------------------------------


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Chemins de toutes les valeurs d'un document JSON."""
    items = (
        value.items()
        if isinstance(value, dict)
        else enumerate(value)
        if isinstance(value, list)
        else ()
    )
    found = [prefix] if prefix else []
    for key, item in items:
        found.extend(_paths(item, (*prefix, key)))
    return found


# Identités exclues : un identifiant ou un nom altéré change ce que les références désignent.
IDENTITY = {"uid", "name", "type", "domain"}
PATHS = [path for path in _paths(MANAGEMENT) if not IDENTITY.intersection(path)]
JUNK = st.sampled_from([None, "", 0, -1, True, [], {}, "x", "Any", [None], {"uid": 3}, "9" * 2000])


def _damaged(changes: list[tuple[tuple[Any, ...], Any]]) -> Any:
    """Copie de l'export où chaque chemin reçoit une valeur inattendue."""
    value = copy.deepcopy(MANAGEMENT)
    for path, junk in changes:
        target: Any = value
        try:
            for step in path[:-1]:
                target = target[step]
            target[path[-1]] = copy.deepcopy(junk)
        except KeyError, IndexError, TypeError:
            continue
    return value


def test_any_beside_other_values_round_trips() -> None:
    """« Any » mêlé à d'autres objets : ces derniers ne comptent pas comme cités."""
    path = ("access-rulebases", 0, "rulebase", 2, "rulebase", 2, "service", 0)
    first = parse(_damaged([(path, "Any")])).document
    assert nir_equivalent(first, parse(render(first).text.encode()).document)


@settings(deadline=None, max_examples=60, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.sampled_from(PATHS), JUNK), min_size=1, max_size=4))
def test_damaged_exports_round_trip(changes: list[tuple[tuple[Any, ...], Any]]) -> None:
    """Un attribut illisible est lu, réécrit et relu à l'identique."""
    first = parse(_damaged(changes)).document
    second = parse(render(first).text.encode()).document
    assert nir_equivalent(first, second)


@settings(deadline=None, max_examples=60, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.sampled_from(_paths(MANAGEMENT)), JUNK), min_size=1, max_size=6))
def test_damaged_identities_never_crash(changes: list[tuple[tuple[Any, ...], Any]]) -> None:
    """Identifiants, noms et types altérés : refus propre, ou export encore lisible."""
    try:
        first = parse(_damaged(changes)).document
    except FwauditError:
        return
    assert parse(render(first).text.encode()).document.devices


# --- Contrat -----------------------------------------------------------------------------------


def test_render_requires_a_device() -> None:
    with pytest.raises(ValidationError, match="sans équipement"):
        render(NirDocument(meta=META, devices=()))


def test_registry() -> None:
    assert get_renderer(Vendor.CHECKPOINT).name == CheckpointRenderer.name


def test_rule_without_parent_has_no_own_columns() -> None:
    result = parse(export(rule("r1", source=["u-h"]), objects=(host("h", 1), obj("t", "tag"))))
    assert "checkpoint.own" not in rules_of(result)["r1"].vendor_extensions
    assert isinstance(result.document.devices[0].contexts[0].rulebases[0], Rulebase)
