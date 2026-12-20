"""Robustesse du parseur Panorama : incohérences, ciblages illisibles, entrées hostiles."""

import contextlib
import copy

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.paloalto.parser import INCOHERENT
from fwaudit.parsers.panorama.templates import superpose
from tests.unit.parsers.panorama.conftest import context, device, fixture_text, parse_bytes

BASE = fixture_text()


def _parse(text: str) -> ParseResult:
    return parse_bytes(text.encode())


def _features(result: ParseResult) -> list[str]:
    return [issue.feature for issue in result.report.issues]


def _rules(result: ParseResult, device_name: str, vsys: str) -> list[str]:
    return [r.name for r in context(result, device_name, vsys).rulebases[0].rules]


def test_hierarchy_cycle_is_truncated() -> None:
    text = BASE.replace(
        '<entry name="region">\n            <id>11</id>',
        '<entry name="region">\n            <id>11</id>\n            <parent-dg>site-a</parent-dg>',
    )
    result = _parse(text)
    assert "panorama.hierarchy" in _features(result)
    assert "region-web" in _rules(result, "fw-site-a-01", "vsys1")


def test_unknown_parent_is_reported() -> None:
    text = BASE.replace("<parent-dg>region</parent-dg>", "<parent-dg>absent</parent-dg>")
    result = _parse(text)
    assert "panorama.hierarchy" in _features(result)
    rules = _rules(result, "fw-site-a-01", "vsys1")
    assert "region-web" not in rules  # le parent inconnu n'est pas inventé
    assert "site-a-ssh" in rules


def test_duplicate_membership_keeps_first_group() -> None:
    text = BASE.replace(
        '<entry name="orphelin">\n          <address>',
        '<entry name="orphelin">\n          <devices><entry name="SN-LAB-0001"/></devices>'
        "\n          <address>",
    )
    result = _parse(text)
    assert "panorama.membership" in _features(result)
    assert device(result, "fw-site-a-01").vendor_extensions["paloalto.device_group"] == ["site-a"]


def test_unreadable_target_keeps_the_rule() -> None:
    text = BASE.replace("<negate>yes</negate>", "<negate>yes</negate><inconnu/>")
    result = _parse(text)
    assert "panorama.target" in _features(result)
    assert "site-a-sauf-0002" in _rules(result, "SN-LAB-0002", "vsys2")


def test_target_restricted_to_another_vsys() -> None:
    text = BASE.replace(
        '<entry name="SN-LAB-0001"/>\n                    </devices>\n                  </target>',
        '<entry name="SN-LAB-0001"><vsys><entry name="vsys9"/></vsys></entry>'
        "\n                    </devices>\n                  </target>",
    )
    result = _parse(text)
    assert "site-a-ssh" not in _rules(result, "fw-site-a-01", "vsys1")


def test_target_without_devices_and_negate() -> None:
    text = BASE.replace(
        '<devices>\n                      <entry name="SN-LAB-0002"/>\n'
        "                    </devices>\n                    <negate>yes</negate>",
        "<negate>yes</negate>",
    )
    result = _parse(text)
    assert "site-a-sauf-0002" not in _rules(result, "fw-site-a-01", "vsys1")


def test_firewall_without_template() -> None:
    text = BASE.replace('<entry name="SN-LAB-0002"/>\n          </devices>', "</devices>")
    result = _parse(text)
    assert "panorama.no-template" in _features(result)
    ctx = context(result, "SN-LAB-0002", "vsys2")
    assert ctx.admin_access is None
    assert "zone.unresolved" in _features(result)


def test_template_cited_directly() -> None:
    text = BASE.replace('<entry name="SN-LAB-0002"/>\n          </devices>', "</devices>").replace(
        '<entry name="tpl-inutilise">',
        '<entry name="tpl-inutilise">\n          <devices><entry name="SN-LAB-0002"/></devices>',
    )
    result = _parse(text)
    assert device(result, "SN-LAB-0002").vendor_extensions["paloalto.template_stack"] == (
        "tpl-inutilise"
    )


def test_stack_member_missing_is_ignored() -> None:
    text = BASE.replace("<member>tpl-site-a</member>", "<member>tpl-absent</member>")
    result = _parse(text)
    dmz = next(z for z in context(result, "fw-site-a-01", "vsys1").zones if z.name == "dmz")
    assert dmz.interface_ids  # zones de tpl-base seules


def test_shared_section_is_optional() -> None:
    start = BASE.index("  <shared>")
    end = BASE.index("</shared>") + len("</shared>")
    result = _parse(BASE[:start] + BASE[end:])
    assert _rules(result, "fw-site-a-01", "vsys1")[0] == "region-web"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('<?xml version="1.0"?><config><device-group/></config>', "devices"),
        ('<?xml version="1.0"?><autre><device-group/></autre>', "racine"),
    ],
)
def test_invalid_exports_are_refused(text: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _parse(text)


def test_superpose_requires_a_layer() -> None:
    with pytest.raises(ValueError, match="couche"):
        superpose(())


MUTATED_TEXTS = ["any", "", "yes", "no", "$inconnue", "192.0.2.5", "region", "SN-LAB-0001"]


def _mutate(data: st.DataObject, root: xml.Element) -> None:
    """Supprime, duplique un sous-arbre, ou remplace le texte d'une feuille."""
    nodes = [node for node in root.iter() if node.getparent() is not None]
    victim = data.draw(st.sampled_from(nodes))
    parent = victim.getparent()
    operation = data.draw(st.sampled_from(["delete", "duplicate", "text"]))
    if operation == "delete" and parent is not None:
        parent.remove(victim)
    elif operation == "duplicate":
        victim.addnext(copy.deepcopy(victim))
    elif not len(victim):
        victim.text = data.draw(st.sampled_from(MUTATED_TEXTS))


@settings(deadline=3000, suppress_health_check=[HealthCheck.too_slow], max_examples=150)
@given(st.data())
def test_random_mutations_parse_or_are_refused(data: st.DataObject) -> None:
    """Un export muté s'analyse de façon déterministe, ou est refusé : jamais de NIR incohérent."""
    root = xml.parse_bytes(BASE.encode())
    xml.strip_whitespace(root)
    for _ in range(data.draw(st.integers(1, 3))):
        _mutate(data, root)
    payload = xml.to_text(root).encode()
    try:
        first = parse_bytes(payload)
    except ValidationError as error:
        assert INCOHERENT not in str(error)
        return
    assert parse_bytes(payload).document == first.document


@settings(deadline=2000, max_examples=200)
@given(st.binary(max_size=2048))
def test_random_bytes_never_crash(payload: bytes) -> None:
    with contextlib.suppress(ValidationError):
        parse_bytes(b"<config><device-group/>" + payload)


def test_comments_and_missing_entry_variable() -> None:
    text = BASE.replace(
        "<config>\n            <devices>", "<config>\n<!-- c -->\n            <devices>"
    ).replace('<entry name="192.0.2.1/25"/>', '<entry name="$ip-absente"/>')
    result = _parse(text)
    warnings = [i.explanation for i in result.report.issues if i.feature == "panorama.variable"]
    assert any("$ip-absente" in w for w in warnings)


def test_template_without_device_section() -> None:
    text = BASE.replace('<entry name="SN-LAB-0002"/>\n          </devices>', "</devices>").replace(
        '<entry name="tpl-inutilise">\n          <config>\n            <devices>\n'
        '              <entry name="localhost.localdomain"/>\n            </devices>',
        '<entry name="tpl-inutilise">\n          <devices><entry name="SN-LAB-0002"/></devices>'
        "\n          <config>",
    )
    result = _parse(text)
    ctx = context(result, "SN-LAB-0002", "vsys2")
    assert ctx.zones == () or all(z.vendor_extensions.get("paloalto.unresolved") for z in ctx.zones)


def test_target_entry_without_name_is_unreadable() -> None:
    text = BASE.replace(
        '<entry name="SN-LAB-0001"/>\n                    </devices>\n                  </target>',
        "<entry/>\n                    </devices>\n                  </target>",
    )
    result = _parse(text)
    assert "panorama.target" in _features(result)
    assert "site-a-ssh" in _rules(result, "SN-LAB-0002", "vsys2")


def test_incoherent_nir_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from fwaudit.parsers.panorama import parser as module  # noqa: PLC0415

    def broken(*_args: object) -> None:
        raise ValueError("défaut simulé")

    monkeypatch.setattr(module, "_device", broken)
    with pytest.raises(ValidationError, match=INCOHERENT):
        _parse(BASE)
