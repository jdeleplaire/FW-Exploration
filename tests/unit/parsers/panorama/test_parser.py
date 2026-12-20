"""Tests du parseur Panorama (ADR-0015) sur l'export synthétique."""

from datetime import UTC, datetime
from typing import Any

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import Context
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto import PanosParser
from fwaudit.parsers.panorama import PanoramaParser
from fwaudit.parsers.registry import detect_parser
from fwaudit.renderers.paloalto import PanosRenderer
from tests.unit.parsers.panorama.conftest import (
    KEY,
    context,
    device,
    fixture_text,
    parse_bytes,
)

FW1 = "fw-site-a-01"
FW2 = "SN-LAB-0002"


def _rules(ctx: Context) -> list[str]:
    return [rule.name for rule in ctx.rulebases[0].rules]


def _features(result: ParseResult) -> list[str]:
    return [issue.feature for issue in result.report.issues]


# --- Détection ------------------------------------------------------------------------------------


def test_detection_separates_panorama_from_firewall() -> None:
    data = fixture_text().encode()
    assert PanoramaParser().detect(data)
    assert not PanosParser().detect(data)
    assert detect_parser(data).name == "paloalto.panorama"
    standalone = fixture_text("equivalent_fw1.xml").encode()
    assert detect_parser(standalone).name == "paloalto.panos"
    assert not PanoramaParser().detect(standalone)


# --- Structure ------------------------------------------------------------------------------------


def test_devices_and_roles(panorama: ParseResult) -> None:
    names = [d.name for d in panorama.document.devices]
    assert names == ["panorama-lab", FW1, FW2]
    console = device(panorama, "panorama-lab")
    assert console.vendor_extensions["paloalto.role"] == "panorama"
    assert console.os_version == "11.1.0"
    assert [c.kind for c in console.contexts] == ["panorama"]
    fw1 = device(panorama, FW1)
    assert fw1.os_version is None  # version des pare-feu absente de l'export
    assert fw1.vendor_extensions["paloalto.serial"] == "SN-LAB-0001"
    assert fw1.vendor_extensions["paloalto.device_group"] == ["site-a"]
    assert fw1.vendor_extensions["paloalto.template_stack"] == "stack-site-a"
    assert [c.name for c in device(panorama, FW2).contexts] == ["vsys2"]
    assert panorama.document.meta.parser == "paloalto.panorama"


def test_hostname_falls_back_to_serial_when_variable_is_missing(panorama: ParseResult) -> None:
    assert device(panorama, FW2).vendor_extensions["paloalto.serial"] == "SN-LAB-0002"
    assert "panorama.variable" in _features(panorama)


# --- Politique effective --------------------------------------------------------------------------


def test_effective_order_and_targeting(panorama: ParseResult) -> None:
    assert _rules(context(panorama, FW1, "vsys1")) == [
        "shared-bloque",
        "region-web",
        "site-a-ssh",
        "site-a-sauf-0002",
        "region-dns",
        "shared-refus-final",
    ]
    # Ciblée sur SN-LAB-0001, et exclue (negate) pour SN-LAB-0002.
    assert _rules(context(panorama, FW2, "vsys2")) == [
        "shared-bloque",
        "region-web",
        "region-dns",
        "shared-refus-final",
    ]


def test_rules_carry_their_origin(panorama: ParseResult) -> None:
    rules = {r.name: r for r in context(panorama, FW1, "vsys1").rulebases[0].rules}
    assert rules["shared-bloque"].vendor_extensions["paloalto.scope"] == "shared"
    assert rules["shared-bloque"].vendor_extensions["paloalto.rulebase_stage"] == "pre"
    assert rules["region-dns"].vendor_extensions["paloalto.device_group"] == "region"
    assert rules["region-dns"].vendor_extensions["paloalto.rulebase_stage"] == "post"
    assert rules["site-a-ssh"].vendor_extensions["paloalto.panorama"] is True
    assert rules["site-a-ssh"].source_ref is not None
    assert "device-group/entry[@name='site-a']" in (rules["site-a-ssh"].source_ref.xpath or "")


def test_lowest_device_group_wins_everywhere(panorama: ParseResult) -> None:
    ctx = context(panorama, FW1, "vsys1")
    index = ContextIndex(ctx)
    rules = {r.name: r for r in ctx.rulebases[0].rules}
    expected = index.resolve_addresses([_address(ctx, "192.0.2.20")])
    # Règle du niveau « site-a » et groupe du niveau parent « region » : même objet srv-web.
    assert index.resolve_addresses(rules["site-a-ssh"].destinations) == expected
    assert index.resolve_addresses(rules["region-web"].destinations) == expected


def _address(ctx: Context, value: str) -> str:
    return next(a.id for a in ctx.addresses if a.value == value)


def test_unapplied_rule_and_empty_group_are_kept(panorama: ParseResult) -> None:
    console = context(panorama, "panorama-lab", "panorama")
    paths = [u.source_ref.xpath or "" for u in console.unparsed if u.source_ref]
    assert any("site-a-ailleurs" in path for path in paths)
    assert any("orphelin" in path for path in paths)
    assert any("tpl-inutilise" in path for path in paths)
    assert "panorama.rule-not-applied" in _features(panorama)
    empty = [i.explanation for i in panorama.report.issues if i.feature == "panorama.empty-group"]
    assert len(empty) == 1
    assert "orphelin" in empty[0]


def test_local_rules_absence_is_reported(panorama: ParseResult) -> None:
    assert _features(panorama).count("panorama.local-rules") == 2


# --- Templates ------------------------------------------------------------------------------------


def test_template_layers_and_variables(panorama: ParseResult) -> None:
    fw1 = context(panorama, FW1, "vsys1")
    zones = {z.name: z for z in fw1.zones}
    dmz_interfaces = [i.name for i in fw1.interfaces if i.zone_id == zones["dmz"].id]
    assert dmz_interfaces == ["ethernet1/3"]  # tpl-site-a l'emporte sur tpl-base
    addresses = {i.name: i.addresses for i in fw1.interfaces}
    assert addresses["ethernet1/1"] == ("203.0.113.2/24",)  # valeur propre au pare-feu
    fw2 = context(panorama, FW2, "vsys2")
    assert {i.name: i.addresses for i in fw2.interfaces}["ethernet1/1"] == ("203.0.113.1/24",)
    admin = fw1.admin_access
    assert admin is not None
    assert admin.banner == "Site A : acces reserve"
    assert admin.ntp_servers == ("192.0.2.123",)
    assert {p for s in admin.services for p in s.protocols} == {"http", "telnet"}


def test_template_elements_point_to_the_imported_file(panorama: ParseResult) -> None:
    zone = next(z for z in context(panorama, FW1, "vsys1").zones if z.name == "dmz")
    assert zone.source_ref is not None
    assert "template/entry[@name='tpl-site-a']" in (zone.source_ref.xpath or "")
    assert zone.source_ref.file == "panorama.xml"
    assert zone.source_ref.line_start is not None


def test_console_administration(panorama: ParseResult) -> None:
    admin = context(panorama, "panorama-lab", "panorama").admin_access
    assert admin is not None
    assert [a.name for a in admin.local_accounts] == ["admin"]
    assert admin.banner == "Acces reserve au laboratoire"


def test_secrets_are_masked(panorama: ParseResult) -> None:
    assert "synthetic-hash-panorama" not in panorama.document.model_dump_json()
    assert "secrets.masked" in _features(panorama)


# --- Équivalence avec un pare-feu autonome ------------------------------------------------------


def _semantics(ctx: Context) -> list[tuple[Any, ...]]:
    """Politique résolue : ce que la règle laisse passer, indépendamment des identifiants."""
    index = ContextIndex(ctx)
    zones = {z.id: z.name for z in ctx.zones}
    apps = {a.id: a.name for a in ctx.applications}

    def names(refs: Any, table: dict[str, str]) -> Any:
        return refs if refs == "any" else tuple(sorted(table[r] for r in refs))

    return [
        (
            rule.name,
            rule.action,
            rule.enabled,
            names(rule.source_zones, zones),
            names(rule.destination_zones, zones),
            index.resolve_addresses(rule.sources),
            index.resolve_addresses(rule.destinations),
            index.resolve_services(rule.services),
            names(rule.applications, apps),
            rule.log.at_end,
        )
        for rule in ctx.rulebases[0].rules
    ]


def test_effective_policy_matches_equivalent_standalone_firewall(panorama: ParseResult) -> None:
    request = ParseRequest(
        fixture_text("equivalent_fw1.xml").encode(),
        "equivalent_fw1.xml",
        datetime(2026, 12, 20, tzinfo=UTC),
        KEY,
    )
    standalone = PanosParser().parse(request).document.devices[0].contexts[0]
    effective = context(panorama, FW1, "vsys1")
    assert _semantics(effective) == _semantics(standalone)
    nat = effective.nat_rulebases[0].rules[0]
    reference = standalone.nat_rulebases[0].rules[0]
    left, right = ContextIndex(effective), ContextIndex(standalone)
    assert nat.name == reference.name
    assert left.resolve_addresses([nat.translated_destination_id or ""]) == right.resolve_addresses(
        [reference.translated_destination_id or ""]
    )


# --- Export natif ---------------------------------------------------------------------------------


def test_native_export_is_refused(panorama: ParseResult) -> None:
    with pytest.raises(ValidationError, match="Panorama"):
        PanosRenderer().render(panorama.document)


def test_parsing_is_deterministic() -> None:
    data = fixture_text().encode()
    assert parse_bytes(data).document == parse_bytes(data).document
