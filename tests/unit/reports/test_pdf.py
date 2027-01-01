"""Tests de l'écriture PDF et du rapport PDF (structure, échappements, pagination)."""

import re
import zlib

import pytest

from fwaudit.audit.result import AuditResult
from fwaudit.reports import pdf as module
from fwaudit.reports.pdf import (
    MAX_PAGES,
    PdfBuilder,
    Style,
    chars_per_line,
    pdf_string,
    unicode_string,
    wrap,
)
from fwaudit.reports.pdf_report import pdf_report

from .conftest import INFO, with_hostile_names

CREATED = "D:20261220090500Z"


def objects(data: bytes) -> dict[int, int]:
    """Position de chaque objet ``n 0 obj`` dans le fichier."""
    return {int(m[1]): m.start() for m in re.finditer(rb"(?m)^(\d+) 0 obj$", data)}


def check_structure(data: bytes) -> None:
    """Vérifie en-tête, table des références croisées, startxref et fin de fichier."""
    assert data.startswith(b"%PDF-1.4\n")
    assert data.endswith(b"%%EOF\n")
    startxref = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", data)[1])  # type: ignore[index]
    assert data[startxref:].startswith(b"xref\n0 ")
    header = re.match(rb"xref\n0 (\d+)\n", data[startxref:])
    assert header is not None
    count = int(header[1])
    entries = data[startxref + header.end() :].split(b"trailer")[0]
    lines = entries.split(b"\n")[:count]
    assert lines[0] == b"0000000000 65535 f "
    found = objects(data)
    assert len(found) == count - 1
    for number, line in enumerate(lines[1:], start=1):
        assert len(line) + 1 == 20  # entrées de 20 octets, fin de ligne comprise
        assert int(line[:10]) == found[number]
    assert f"/Size {count}".encode() in data


def page_texts(data: bytes) -> list[bytes]:
    """Flux de contenu décompressés, dans l'ordre des pages."""
    return [
        zlib.decompress(m[1])
        for m in re.finditer(rb"stream\n(.*?)\nendstream", data, flags=re.DOTALL)
    ]


def test_pdf_string_escapes_and_encodes() -> None:
    assert pdf_string("a(b)c\\d") == b"(a\\(b\\)c\\\\d)"
    assert pdf_string("é") == b"(\\351)"
    assert pdf_string("≠") == b"(?)"
    assert pdf_string("«x»") == b"(\\253x\\273)"
    assert unicode_string("é") == b"<FEFF00E9>"


def test_wrap() -> None:
    assert wrap("un deux trois", 7) == ["un deux", "trois"]
    assert wrap("", 10) == [""]
    assert wrap("a\n\nb", 10) == ["a", "", "b"]
    assert wrap("x\x00y", 10) == ["x y"]
    assert wrap("abcdefghij", 4) == ["abcd", "efgh", "ij"]
    assert wrap("un deux trois quatre", 9, hanging=2) == ["un deux", "  trois", "  quatre"]
    assert chars_per_line(9) == 91
    assert chars_per_line(9, indent=10_000) == 1


def test_empty_builder_produces_one_valid_page() -> None:
    data = PdfBuilder("Vide").build(created=CREATED)
    check_structure(data)
    assert b"/Count 1" in data
    assert b"page 1 / 1" in page_texts(data)[0]


def test_builder_paginates_and_styles() -> None:
    pdf = PdfBuilder("Long")
    pdf.space(10)  # ignoré : aucune page encore
    pdf.heading("Titre")
    for number in range(200):
        pdf.text(f"ligne {number}", Style(color=(1, 0, 0)) if number == 0 else Style())
    data = pdf.build(created=CREATED)
    check_structure(data)
    pages = page_texts(data)
    assert len(pages) == len(pdf.pages) > 1
    assert f"/Count {len(pages)}".encode() in data
    assert b"1.000 0.000 0.000 rg" in pages[0]
    assert b"/F2 13 Tf" in pages[0]
    assert f"page {len(pages)} / {len(pages)}".encode() in pages[-1]


def test_report_structure_and_content(result: AuditResult) -> None:
    data = pdf_report(result, INFO)
    check_structure(data)
    text = b"".join(page_texts(data))
    assert b"(Rapport d'audit)" in text
    assert b"ANSSI-FLT-001" in text
    assert b"\\340 v\\351rifier" in text  # « à vérifier » en WinAnsi
    assert b"/CreationDate (D:20261220090500Z)" in data
    assert pdf_report(result, INFO) == data  # déterministe


def test_report_escapes_hostile_values(result: AuditResult) -> None:
    text = b"".join(page_texts(pdf_report(with_hostile_names(result), INFO)))
    assert b"\\(a\\) \\\\ b ? c" in text


def test_report_without_findings_or_warnings(result: AuditResult) -> None:
    controls = tuple(o.model_copy(update={"reference_a_verifier": False}) for o in result.controls)
    empty = result.model_copy(update={"findings": (), "notes": (), "controls": controls})
    text = b"".join(page_texts(pdf_report(empty, INFO)))
    assert b"(Aucun constat.)" in text
    assert b"Avertissements" not in text


def test_report_lists_rule_errors(result: AuditResult) -> None:
    broken = result.controls[0].model_copy(update={"error": "ValueError : boum"})
    only = result.model_copy(update={"controls": (broken,), "findings": ()})
    text = b"".join(page_texts(pdf_report(only, INFO)))
    assert text.count(b"ValueError : boum") == 2  # avertissements et bilan


def test_report_is_truncated_beyond_max_pages(
    result: AuditResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "MAX_PAGES", 1)
    text = b"".join(page_texts(pdf_report(result, INFO)))
    assert b"Rapport PDF tronqu\\351" in text
    assert MAX_PAGES == 2000
