"""Conversion de chaque configuration synthétique vers chaque constructeur (critère de sortie)."""

from __future__ import annotations

import pytest

from fwaudit.conversion.engine import convert, isolate, rule_count, targets_for
from fwaudit.conversion.result import ConversionResult, Status
from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.report import Severity

from .helpers import load, read

SOURCES = {
    "paloalto/multi_vsys.xml": Vendor.PALOALTO,
    "paloalto/single_vsys.xml": Vendor.PALOALTO,
    "paloalto/edge_cases.xml": Vendor.PALOALTO,
    "panorama/panorama.xml": Vendor.PALOALTO,
    "fortinet/fortigate.conf": Vendor.FORTINET,
    "fortinet/edge_cases.conf": Vendor.FORTINET,
    "fortinet/multi_vdom.conf": Vendor.FORTINET,
    "checkpoint/management_export.json": Vendor.CHECKPOINT,
    "checkpoint/multi_domain.json": Vendor.CHECKPOINT,
    "checkpoint/gaia_configuration.txt": Vendor.CHECKPOINT,
    "cisco/asa.txt": Vendor.CISCO,
    "cisco/ftd.txt": Vendor.CISCO,
    "cisco/multi_context.txt": Vendor.CISCO,
    "cisco/fmc_export.json": Vendor.CISCO,
    "juniper/srx.set": Vendor.JUNIPER,
    "juniper/srx.xml": Vendor.JUNIPER,
    "juniper/groupes.conf": Vendor.JUNIPER,
    "juniper/systemes_logiques.set": Vendor.JUNIPER,
}
PAIRS = [(path, t) for path, source in SOURCES.items() for t in Vendor if t is not source]


@pytest.mark.parametrize(("path", "target"), PAIRS)
def test_every_pair_converts_and_lists_its_losses(path: str, target: Vendor) -> None:
    document = load(path)
    for device in document.devices:
        conversion = convert(document, device.id, target, read)
        result = conversion.result
        assert conversion.text
        # La configuration produite est toujours relue par le parseur du constructeur cible.
        features = {i.feature for i in result.report.issues}
        assert "conversion.unreadable" not in features
        assert len(result.contexts) == len(device.contexts)
        # Aucune règle ne disparaît de la comparaison.
        compared = sum(
            r.source is not None for c in result.contexts for r in (*c.rules, *c.nat_rules)
        )
        assert compared == rule_count(device)
        _check_losses(result)
        assert ConversionResult.model_validate_json(result.model_dump_json()) == result


def _check_losses(result: ConversionResult) -> None:
    """Toute règle ouvrante bloque l'export ; toute règle qui diffère est citée au rapport."""
    texts = " ".join(i.explanation for i in result.report.issues)
    blocking = " ".join(
        i.explanation for i in result.report.issues if i.severity is Severity.BLOCKING
    )
    for context in result.contexts:
        for row in (*context.rules, *context.nat_rules):
            if row.status is Status.IDENTICAL:
                assert not row.opens and not row.differences
                continue
            name = (row.source or row.targets[0]).name
            assert row.differences
            assert name in texts, f"{name} ({row.status}) : écart non signalé"
            if row.opens:
                assert result.report.incomplete
                assert name in blocking, f"{name} : ouverture non bloquante"


def test_faithful_conversion_has_no_blocking_point() -> None:
    document = load("checkpoint/multi_domain.json")
    device = document.devices[0]
    result = convert(document, device.id, Vendor.PALOALTO, read).result
    assert result.statuses()[Status.IDENTICAL] == rule_count(device)
    assert not result.report.issues


def test_target_must_differ_and_device_must_exist() -> None:
    document = load("cisco/ftd.txt")
    device = document.devices[0]
    assert Vendor.CISCO not in targets_for(device) and len(targets_for(device)) == 4
    with pytest.raises(ValidationError, match="autre constructeur"):
        convert(document, device.id, Vendor.CISCO, read)
    with pytest.raises(ValidationError, match="introuvable"):
        convert(document, "device-" + "0" * 24, Vendor.JUNIPER, read)


def test_one_device_is_converted_at_a_time() -> None:
    document = load("panorama/panorama.xml")
    device = next(d for d in document.devices if d.name == "fw-site-a-01")
    single, found = isolate(document, device.id)
    assert found is device and single.devices == (device,)
    conversion = convert(document, device.id, Vendor.FORTINET, read)
    assert "SN-LAB-0002" not in conversion.text


def test_unreadable_output_is_blocking() -> None:
    """Une erreur de rendu devient un point du rapport, jamais une conversion silencieuse."""
    document = load("cisco/ftd.txt")

    def refuse(_data: bytes, _name: str) -> NirDocument:
        raise ValidationError("format non reconnu")

    result = convert(document, document.devices[0].id, Vendor.JUNIPER, refuse).result
    assert result.report.incomplete and result.contexts == ()
    issue = result.report.issues[-1]
    assert issue.feature == "conversion.unreadable" and "format non reconnu" in issue.explanation


def test_a_silent_widening_by_the_renderer_is_caught() -> None:
    """Contrôle indépendant : un renderer qui élargirait une règle sans le dire est démasqué."""
    document = load("cisco/ftd.txt")

    def tampered(data: bytes, name: str) -> NirDocument:
        written = read(data, name)
        device = written.devices[0]
        context = device.contexts[0]
        base = context.rulebases[-1]
        wide = [
            r.model_copy(update={"sources": "any", "destinations": "any", "services": "any"})
            for r in base.rules
        ]
        bases = (*context.rulebases[:-1], base.model_copy(update={"rules": tuple(wide)}))
        changed = context.model_copy(update={"rulebases": bases})
        return written.model_copy(
            update={"devices": (device.model_copy(update={"contexts": (changed,)}),)}
        )

    result = convert(document, document.devices[0].id, Vendor.JUNIPER, tampered).result
    widened = [r for c in result.contexts for r in c.rules if r.opens]
    assert widened and all(r.status is Status.WIDENED for r in widened)
    assert "comparison.policy.widened" in {i.feature for i in result.report.issues}
