"""Tests du renderer FortiOS sur des NIR sans extension FortiOS (futures conversions)."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Action, Rulebase
from fwaudit.model.report import Severity
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.fortinet import FortiosParser
from fwaudit.parsers.paloalto import PanosParser
from fwaudit.renderers.fortinet import FortiosRenderer
from fwaudit.renderers.registry import get_renderer
from tests.unit.model.strategies import META, documents
from tests.unit.renderers.test_paloalto_renderer import foreign_document

PAN_FIXTURES = (
    Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "parsers" / "paloalto"
)
AT = datetime(2026, 12, 20, tzinfo=UTC)


def reparse(text: str) -> NirDocument:
    """Réanalyse un texte FortiOS produit par le renderer."""
    return FortiosParser().parse(ParseRequest(text.encode(), "out.conf", AT, bytes(32))).document


def _features(document: NirDocument) -> set[str]:
    return {issue.feature for issue in FortiosRenderer().render(document).report.issues}


def test_foreign_document_renders_and_reports() -> None:
    result = FortiosRenderer().render(foreign_document())
    features = {issue.feature for issue in result.report.issues}
    assert {"admin.synthesized", "secrets.markers", "policy.reject", "unparsed"} <= features
    assert any(i.severity == Severity.LOSS for i in result.report.issues)
    assert result.filename.endswith(".conf")
    assert result.media_type == "text/plain"
    text = result.text
    assert '    set hostname "fw-convert"' in text
    assert "    set admintimeout 15" in text
    assert "config firewall " + "policy" in text
    assert "        set action deny" in text  # rejet actif → refus FortiOS
    assert "FWAUDIT-SECRET-REF:" in text


def test_foreign_document_rendering_reparses() -> None:
    document = reparse(FortiosRenderer().render(foreign_document()).text)
    device = document.devices[0]
    assert device.name == "fw-convert"
    ctx = device.contexts[0]
    assert ctx.name == "root"
    assert [r.name for r in ctx.rulebases[0].rules] == ["r1"]
    rule = ctx.rulebases[0].rules[0]
    assert rule.action is Action.DENY
    assert ctx.admin_access is not None
    assert ctx.admin_access.session_timeout_minutes == 15


@pytest.mark.parametrize("path", sorted(PAN_FIXTURES.glob("*.xml")), ids=lambda p: p.stem)
def test_panos_documents_convert_through_the_nir(path: Path) -> None:
    """Conversion PAN-OS → NIR → FortiOS : le texte produit est une sauvegarde FortiOS lisible."""
    request = ParseRequest(path.read_bytes(), path.name, AT, bytes(32))
    source = PanosParser().parse(request).document
    result = FortiosRenderer().render(source)
    document = reparse(result.text)
    assert len(document.devices[0].contexts) == len(source.devices[0].contexts)
    rules = sum(len(rb.rules) for c in source.devices[0].contexts for rb in c.rulebases)
    rendered = sum(len(rb.rules) for c in document.devices[0].contexts for rb in c.rulebases)
    assert rendered == rules


def test_several_rulebases_are_flattened() -> None:
    document = foreign_document()
    device = document.devices[0]
    context = device.contexts[0]
    first = context.rulebases[0]
    second = Rulebase(id=make_id("rulebase", "ctx", "post"), name="post", order=1)
    patched = context.model_copy(update={"rulebases": (first, second)})
    document = document.model_copy(
        update={"devices": (device.model_copy(update={"contexts": (patched,)}),)}
    )
    assert "policy.rulebases" in _features(document)


def test_only_first_device_is_rendered() -> None:
    document = foreign_document()
    device = document.devices[0]
    other = device.model_copy(update={"id": make_id("device", "x", "other"), "contexts": ()})
    assert "devices" in _features(document.model_copy(update={"devices": (device, other)}))


def test_foreign_fortios_block_that_does_not_parse_is_reported() -> None:
    document = foreign_document()
    device = document.devices[0]
    context = device.contexts[0]
    blocks = tuple(
        b.model_copy(update={"vendor_extensions": {"fortinet.path": []}, "text": 'set "'})
        for b in context.unparsed
    )
    patched = context.model_copy(update={"unparsed": blocks})
    document = document.model_copy(
        update={"devices": (device.model_copy(update={"contexts": (patched,)}),)}
    )
    result = FortiosRenderer().render(document)
    assert any(i.feature == "unparsed" for i in result.report.issues)
    assert 'set "' not in result.text


@settings(deadline=3000, max_examples=60, suppress_health_check=[HealthCheck.too_slow])
@given(documents())
def test_generated_documents_render_to_valid_fortios(document: NirDocument) -> None:
    text = FortiosRenderer().render(document).text
    assert reparse(text).devices[0].contexts


def test_render_requires_a_device() -> None:
    with pytest.raises(ValidationError, match="sans équipement"):
        FortiosRenderer().render(NirDocument(meta=META, devices=()))


def test_registry() -> None:
    assert get_renderer(Vendor.FORTINET).name == "fortinet.fortios"
