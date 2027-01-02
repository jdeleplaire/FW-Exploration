"""Export groupé de Panorama : reconnaissance, rattachement, fusion et arborescence."""

from __future__ import annotations

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import OriginLevel
from fwaudit.model.scope import ConfigScope
from fwaudit.parsers.archive import ArchiveLimits
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.panorama.bundle import console_file
from fwaudit.parsers.registry import detect_parser
from fwaudit.vendors.paloalto import EXT_LOCAL_CONFIG, PANORAMA_PARSER_NAME
from tests.bundles import BUNDLE, archive, bundle, bundle_files

from .conftest import IMPORTED_AT, KEY, context, device, parse_bytes

CONSOLE = "export/panorama-config.xml"
PARIS = "export/SN-LOT-0001.xml"


def parse(data: bytes, **options: int) -> ParseResult:
    """Analyse une archive, format détecté."""
    limits = ArchiveLimits(**options)
    request = ParseRequest(data, "lot.tgz", IMPORTED_AT, KEY, archive_limits=limits)
    return detect_parser(data).parse(request)


def issues(result: ParseResult, feature: str) -> list[str]:
    """Explications des points d'une nature."""
    return [i.explanation for i in result.report.issues if i.feature == feature]


@pytest.fixture(scope="module")
def lot() -> ParseResult:
    """Archive synthétique complète."""
    return parse(bundle())


def test_every_firewall_is_read(lot: ParseResult) -> None:
    document = lot.document
    assert document.meta.parser == PANORAMA_PARSER_NAME
    assert [(d.name, d.os_version) for d in document.devices] == [
        ("panorama-lot", "11.1.0"),
        ("fw-paris-01", "11.1.4"),
        ("fw-paris-02", "11.1.4"),
        ("fw-lyon-01", "11.1.4"),  # rattaché par son nom d'hôte
        ("fw-isole", "11.1.4"),
    ]
    assert device(lot, "fw-lyon-01").vendor_extensions[EXT_LOCAL_CONFIG] is True
    assert EXT_LOCAL_CONFIG not in device(lot, "fw-isole").vendor_extensions
    assert "inconnu.xml" in issues(lot, "bundle.standalone")[0]
    assert "4 configuration(s)" in issues(lot, "bundle.content")[0]
    assert "lisez-moi.txt" in issues(lot, "bundle.ignored")[0]


def test_local_rules_are_evaluated_between_pushed_rules(lot: ParseResult) -> None:
    ctx = context(lot, "fw-paris-01", "vsys1")
    rules = [r for b in ctx.rulebases if b.name != "default" for r in b.rules]
    assert [r.name for r in rules] == [
        "shared-bloque",
        "shared-tout-ouvert-web",
        "france-web",
        "paris-tout",
        "local-ssh",
        "local-sans-log",
        "france-sortie",
        "shared-refus-final",
    ]
    local = rules[4]
    assert local.origin is not None and not local.origin.pushed
    assert local.source_ref is not None and local.source_ref.file == f"lot.tgz!{PARIS}"
    assert rules[0].source_ref is not None
    assert rules[0].source_ref.file == f"lot.tgz!{CONSOLE}"
    assert issues(lot, "panorama.pushed-copy")  # « ancienne-copie » n'est pas analysée
    assert not any("fw-paris" in text for text in issues(lot, "panorama.local-rules"))


def test_local_objects_win_over_pushed_objects(lot: ParseResult) -> None:
    ctx = context(lot, "fw-paris-01", "vsys1")
    names = {a.id: a for a in ctx.addresses}
    rules = {r.name: r for b in ctx.rulebases for r in b.rules}

    def value(rule: str) -> str:
        return str(names[rules[rule].destinations[0]].value)

    assert "192.0.2.99" in value("local-ssh")
    assert "192.0.2.99" in value("france-web")  # même nom : l'objet du pare-feu s'applique
    shared = names[rules["local-sans-log"].sources[0]]
    assert shared.name == "net-partage"
    assert shared.origin is not None and shared.origin.level is OriginLevel.SHARED
    assert not shared.origin.pushed


def test_local_settings_win_over_templates(lot: ParseResult) -> None:
    ctx = context(lot, "fw-paris-01", "vsys1")
    admin = ctx.admin_access
    assert admin is not None
    assert admin.banner == "Banniere locale"
    assert admin.ntp_servers == ("192.0.2.123",)
    assert admin.value_origins["banner"].pushed is False
    assert admin.value_origins["ntp_servers"].name == "tpl-paris"
    assert admin.local_accounts[0].origin is not None
    assert admin.local_accounts[0].origin.name == "tpl-base"
    assert [i.addresses for i in ctx.interfaces] == [("203.0.113.9/24",), ("192.0.2.1/25",)]
    (text,) = [t for t in issues(lot, "panorama.local-override") if "SN-LOT-0001" in t]
    assert "login-banner" in text and "2 réglage(s)" in text
    # Un vsys vide dans le fichier du pare-feu ne remplace pas celui du template.
    assert {z.name for z in context(lot, "fw-paris-02", "vsys1").zones} == {"trust", "untrust"}


def test_a_vsys_without_device_group_keeps_its_local_policy(lot: ParseResult) -> None:
    ctx = context(lot, "fw-paris-02", "vsys2")
    assert [r.name for r in ctx.rulebases[0].rules] == ["vsys2-locale"]


def scope(result: ParseResult, level: OriginLevel, name: str | None) -> ConfigScope:
    """Niveau désigné."""
    return next(s for s in result.document.scopes if (s.ref.level, s.ref.name) == (level, name))


def test_hierarchy_is_rebuilt(lot: ParseResult) -> None:
    levels = [(s.ref.level.value, s.ref.name) for s in lot.document.scopes]
    assert levels == [
        ("shared", None),
        ("device_group", "france"),
        ("device_group", "paris"),
        ("device_group", "lyon"),
        ("device_group", "vide"),
        ("template", "tpl-base"),
        ("template", "tpl-paris"),
        ("template_stack", "pile-paris"),
        ("template_stack", "pile-lyon"),
    ]
    paris = scope(lot, OriginLevel.DEVICE_GROUP, "paris")
    assert [ref.name for ref in paris.inherits] == ["france", None]
    france = scope(lot, OriginLevel.DEVICE_GROUP, "france")
    assert (len(france.assigned), len(france.contexts)) == (0, 3)
    assert not scope(lot, OriginLevel.DEVICE_GROUP, "vide").contexts
    pile = scope(lot, OriginLevel.TEMPLATE_STACK, "pile-paris")
    assert [ref.name for ref in pile.inherits] == ["tpl-paris", "tpl-base"]


def test_plain_export_has_the_same_hierarchy() -> None:
    result = parse_bytes(bundle_files()[CONSOLE])
    groups = [s.ref.name for s in result.document.scopes if s.ref.level is OriginLevel.DEVICE_GROUP]
    assert groups == ["france", "paris", "lyon", "vide"]
    assert len(issues(result, "panorama.local-rules")) == 3


def test_missing_unreadable_and_duplicate_files_are_reported() -> None:
    files = bundle_files()
    duplicate = files[PARIS].replace(b"Banniere locale", b"Banniere locale, plus longue")
    files["export/bis/SN-LOT-0001.xml"] = duplicate
    del files["export/SN-LOT-0002/running-config.xml"]
    files["export/site-de-lyon.xml"] = files["export/site-de-lyon.xml"][:-20]
    files["export/SN-LOT-0003.xml"] = files.pop("export/site-de-lyon.xml")
    files["export/inconnu.xml"] = files["export/inconnu.xml"][:-20]
    result = parse(archive(files))
    assert "export/bis/SN-LOT-0001.xml" in issues(result, "bundle.several")[0]
    assert "SN-LOT-0002" in issues(result, "bundle.missing")[0]
    unreadable = issues(result, "bundle.unreadable")
    assert ["SN-LOT-0003" in t or "inconnu" in t for t in unreadable] == [True, True]
    assert len(result.document.devices) == 4
    admin = context(result, "fw-paris-01", "vsys1").admin_access
    assert admin is not None and admin.banner == "Banniere locale, plus longue"


def test_ambiguous_hostname_is_not_guessed() -> None:
    files = bundle_files()
    files["export/autre-site.xml"] = files["export/site-de-lyon.xml"]
    result = parse(archive(files))
    assert len(issues(result, "bundle.standalone")) == 3
    assert "SN-LOT-0003" in issues(result, "bundle.missing")[0]
    idents = [d.id for d in result.document.devices]
    assert len(set(idents)) == len(idents)


def test_most_complete_console_is_chosen() -> None:
    files = bundle_files()
    other = (BUNDLE / "autre_console.xml").read_bytes()
    files["export/a-autre.xml"] = other + b" " * 200_000  # plus gros, mais sans device group
    assert console_file(files) == CONSOLE
    assert console_file({"fw.xml": files[PARIS]}) is None
    result = parse(archive(files))
    assert "a-autre.xml" in issues(result, "bundle.console")[0]


def test_kept_size_is_bounded() -> None:
    with pytest.raises(ValidationError, match="max_archive_kept_mb"):
        parse(bundle(), max_kept_bytes=2_000)


def test_hostile_firewall_file_does_not_reach_the_model() -> None:
    files = bundle_files()
    head, tail = files[PARIS].split(b"\n", 1)
    entity = b'<!DOCTYPE config [<!ENTITY e SYSTEM "file:///etc/hostname">]>'
    files[PARIS] = head + b"\n" + entity + tail.replace(b"Banniere locale", b"&e;")
    result = parse(archive(files))
    assert "SN-LOT-0001" in issues(result, "bundle.unreadable")[0]
    admin = context(result, "fw-paris-01", "vsys1").admin_access
    assert admin is not None and admin.banner == "Acces reserve"


def test_secrets_of_firewall_files_are_masked() -> None:
    files = bundle_files()
    secret = b"synthetic-secret-local"
    account = (
        b'<mgt-config><users><entry name="local"><phash>' + secret + b"</phash></entry></users>"
        b"</mgt-config><shared>"
    )
    files[PARIS] = files[PARIS].replace(b"<shared>", account, 1)
    result = parse(archive(files))
    assert secret.decode() not in result.document.model_dump_json()
    assert secret.decode() not in result.report.model_dump_json()
    assert "4 secret(s)" in issues(result, "secrets.masked")[0]
