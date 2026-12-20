"""Robustesse du parseur FortiOS : valeurs invalides, cas limites et entrées hostiles."""

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.objects import AddressKind
from fwaudit.parsers.fortinet.builder import ContextBuilder, ParseState
from fwaudit.vendors import fortinet as ft
from tests.unit.parsers.fortinet.conftest import (
    context,
    features,
    fixture_text,
    parse_bytes,
    parse_text,
)

BASE = fixture_text()
EDGE = fixture_text("edge_cases.conf")


def test_non_utf8_is_refused() -> None:
    with pytest.raises(ValidationError, match="UTF-8"):
        parse_bytes(b"config system global\nset hostname \xff\nend\n")


def test_minimal_file_without_vdom_section() -> None:
    result = parse_text("config system global\n    set hostname x\nend\n")
    device = result.document.devices[0]
    assert [c.name for c in device.contexts] == [ft.ROOT_VDOM]
    assert device.model is None


def test_overlong_policy_name_is_released() -> None:
    result = parse_text(BASE.replace('set name "tout-autorise"', 'set name "' + "x" * 1100 + '"'))
    assert "policy.invalid" in features(result)
    names = {u.name for u in context(result).unparsed}
    assert "3" in names


def test_invalid_range_is_released() -> None:
    text = BASE.replace("set start-ip 192.0.2.100", "set start-ip zz", 1)
    result = parse_text(text)
    assert "plage-dhcp" in {u.name for u in context(result).unparsed}


def test_private_key_is_masked() -> None:
    text = BASE.replace(
        "config system dns",
        'config vpn certificate local\n    edit "cert"\n'
        '        set private-key "-----BEGIN ENCRYPTED ' + 'PRIVATE KEY-----"\n    next\nend\n'
        "config system dns",
    )
    result = parse_text(text)
    assert "BEGIN ENCRYPTED" not in result.document.model_dump_json()


def test_ntp_sync_disabled_has_no_server() -> None:
    result = parse_text(EDGE.replace("    set ntpsync enable", "    set ntpsync disable"))
    access = context(result).admin_access
    assert access is not None
    assert access.ntp_servers == ()


def test_redefined_always_and_all_stay_references() -> None:
    text = BASE.replace(
        'edit "all"\n    next',
        'edit "all"\n        set subnet 192.0.2.0 255.255.255.0\n    next',
        1,
    )
    result = parse_text(text)
    rules = context(result).rulebases[0].rules
    assert rules[0].destinations != "any"


def test_builder_helpers_reject_other_names() -> None:
    ctx = ContextBuilder("context-" + "0" * 24, "root", ParseState("f", bytes(32)))
    assert not ctx.covers_all("autre")
    assert ctx.covers_all(ft.ALL)  # objet prédéfini absent du fichier
    assert not ctx.is_always("autre")
    assert ctx.is_always(ft.ALWAYS)


def test_onetime_always_is_not_the_predefined_schedule() -> None:
    text = EDGE.replace(
        'edit "date-invalide"\n        set start "25:00 2026/13/40"',
        'edit "always"\n        set start "08:00 2026/01/01"',
    ).replace('"groupe-plages"\n        set logtraffic', '"always"\n        set logtraffic')
    result = parse_text(text)
    rule = context(result).rulebases[0].rules[1]
    assert rule.schedule_id is not None  # plage « always » redéfinie : référence conservée


def test_vip_range_is_kept() -> None:
    text = EDGE.replace(
        'set mappedip "198.51.100.42" "198.51.100.43"', 'set mappedip "198.51.100.42-198.51.100.44"'
    )
    result = parse_text(text)
    mapped = [a for a in context(result).addresses if a.name == "vip-multi"]
    assert AddressKind.RANGE in {a.kind for a in mapped}
