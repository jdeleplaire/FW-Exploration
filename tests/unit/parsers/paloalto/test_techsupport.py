"""Archive tech-support : choix de la configuration, compteurs, archives hostiles."""

import gzip
import io
import tarfile
import zlib
from pathlib import Path

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.parsers import archive as module
from fwaudit.parsers.archive import ArchiveLimits, select
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto.techsupport import CommandFacts, TechSupportParser, read_commands
from fwaudit.parsers.registry import detect_parser

from .conftest import IMPORTED_AT, KEY, fixture_bytes

SAVED = "opt/pancfg/mgmt/saved-configs"
PANORAMA = Path("tests/fixtures/synthetic/parsers/panorama/panorama.xml").read_bytes()
COMMANDS = b"""\
admin@fw> show system info

hostname: fw-systeme
model: PA-SYNTHETIQUE
sw-version: 11.1.4

admin@fw> show rule-hit-count vsys vsys-name vsys1 rule-base security rules all

Rule Name            Hit Count    Last Hit Timestamp        Last Reset Timestamp
-------------------- ------------ ------------------------- --------------------
sortie-web           1204         Mon Dec 28 10:00:00 2026  -
profil-absent        0            -                         -
ligne-abimee         beaucoup     -                         -

admin@fw> show rule-hit-count vsys vsys-name vsys1 rule-base nat rules all

Rule Name            Hit Count
sortie-web           9
admin@fw> show clock
"""


def build(files: dict[str, bytes], *extra: tarfile.TarInfo, mode: str = "w:gz") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as target:  # type: ignore[call-overload]
        for info in extra:
            target.addfile(info)
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            target.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def parse(data: bytes, limits: ArchiveLimits | None = None) -> ParseResult:
    request = ParseRequest(
        data, "ts.tgz", IMPORTED_AT, KEY, archive_limits=limits or ArchiveLimits()
    )
    return TechSupportParser().parse(request)


def features(result: ParseResult) -> dict[str, str]:
    return {issue.feature: issue.explanation for issue in result.report.issues}


def special(name: str, kind: bytes, link: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, link
    return info


def _long_names(count: int) -> bytes:
    """Suite d'en-têtes de nom long, que la bibliothèque lit récursivement."""
    header = special("x", tarfile.GNUTYPE_LONGNAME).tobuf(format=tarfile.GNU_FORMAT)
    return gzip.compress(header * count + bytes(10_240))


def test_firewall_archive_with_hits() -> None:
    data = build(
        {
            f"{SAVED}/running-config.xml": fixture_bytes("full_system.xml"),
            "tmp/cli/techsupport.txt": COMMANDS,
            "var/log/enorme.log": b"x" * 1000,
        },
        special("lien", tarfile.SYMTYPE, "/etc/passwd"),
        special("dossier", tarfile.DIRTYPE),
    )
    assert detect_parser(data).name == "paloalto.techsupport"
    result = parse(data)
    device = result.document.devices[0]
    assert (device.model, device.os_version) == ("PA-SYNTHETIQUE", "11.1.4")
    used, unused = device.contexts[0].rulebases[0].rules
    assert used.hits is not None and unused.hits is not None
    assert (used.hits.count, used.hits.last_hit) == (1204, "Mon Dec 28 10:00:00 2026")
    assert (unused.hits.count, unused.hits.last_hit) == (0, None)
    source = used.source_ref
    assert source is not None and source.file == f"ts.tgz!{SAVED}/running-config.xml"
    found = features(result)
    assert "2 règle(s) sans valeur, 1 ligne(s)" in found["rule.hits-partial"]  # règles par défaut
    assert {"archive.links", "archive.local-only"} <= set(found)
    assert result.document.meta.parser == "paloalto.panos"


def test_merged_configuration_is_preferred_and_missing_hits_are_said() -> None:
    data = build(
        {
            f"{SAVED}/running-config.xml": fixture_bytes("full_system.xml"),
            f"{SAVED}/.merged-running-config.xml": fixture_bytes("merged/merged.xml"),
        },
        mode="w",
    )
    result = parse(data)
    assert result.document.devices[0].name == "fw-gere"
    assert result.document.devices[0].contexts[0].rulebases[0].rules[0].hits is None
    found = features(result)
    assert "rule.hits-absent" in found and "archive.local-only" not in found
    assert "running-config.xml" in found["archive.configuration"]


def test_panorama_archive() -> None:
    data = build({f"{SAVED}/running-config.xml": PANORAMA, "tmp/cli/a.txt": COMMANDS})
    result = parse(data)
    assert result.document.meta.parser == "paloalto.panorama"
    assert result.document.devices[0].model == "PA-SYNTHETIQUE"
    assert result.document.devices[1].model is None


def test_hit_table_without_its_columns_is_not_guessed() -> None:
    facts = CommandFacts()
    command = b"> show rule-hit-count vsys vsys-name vsys1 rule-base security rules all\n"
    read_commands(command + b"regle 12\n\nRule Name    Autre\nregle        12\n", facts)
    assert facts.tables == 0 and facts.hits == {}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (build({"a.txt": b"x"}), "sans configuration"),
        (build({f"{SAVED}/running-config.xml": b"<autre/>"}), "sans configuration"),
        (build({"../running-config.xml": b"x"}), "chemin sortant"),
        (build({"/etc/running-config.xml": b"x"}), "chemin sortant"),
        (build({"a": b"x"})[:-12], "tronquée"),
        (b"\x1f\x8b" + b"z" * 50, "illisible"),
        (gzip.compress(b"pas un tar" * 200), "tar illisible"),
        (_long_names(3000), "tar illisible"),
    ],
    ids=["texte", "autre-xml", "parent", "absolu", "tronquee", "gzip", "tar", "recursion"],
)
def test_hostile_or_useless_archives_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        parse(data)


def test_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    config = {"running-config.xml": fixture_bytes("full_system.xml")}
    with pytest.raises(ValidationError, match="plus de 1 entrées"):
        parse(build({"a": b"", **config}), ArchiveLimits(max_files=1))
    with pytest.raises(ValidationError, match="taille décompressée"):
        parse(build(config), ArchiveLimits(max_bytes=4096))
    with pytest.raises(ValidationError, match="trop volumineux"):
        parse(build(config), ArchiveLimits(max_kept_bytes=100))
    monkeypatch.setattr(module, "RATIO_FREE_BYTES", 1024 * 1024)
    with pytest.raises(ValidationError, match="taux de compression"):
        parse(build({"zeros": bytes(8 * 1024 * 1024), **config}))


def test_giant_extension_header_is_refused_before_being_read() -> None:
    info = tarfile.TarInfo("pax")
    info.type, info.size = tarfile.XHDTYPE, module.MAX_HEADER_BYTES + 1
    header = info.tobuf(format=tarfile.USTAR_FORMAT)
    with pytest.raises(ValidationError, match="en-tête d'extension"):
        parse(header + bytes(10_240))


def test_trailing_data_after_gzip_member_is_ignored() -> None:
    data = build({"running-config.xml": fixture_bytes("full_system.xml")})
    selection = select(data + b"suite", lambda _name: True, ArchiveLimits())
    assert list(selection.files) == ["running-config.xml"]


def test_inflater_reads_by_bounded_blocks() -> None:
    raw = bytes(3 * module.CHUNK)
    engine = zlib.compressobj(wbits=zlib.MAX_WBITS | 16)
    stream = module._Inflater(engine.compress(raw) + engine.flush(), ArchiveLimits())
    assert stream.readable()
    assert len(stream.read()) == module.CHUNK
    assert len(stream.read(10)) == 10
