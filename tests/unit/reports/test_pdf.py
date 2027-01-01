"""Tests de l'écriture PDF et du rapport PDF (structure, échappements, pagination)."""

import re
import zlib

from fwaudit.reports.pdf import (
    BOTTOM,
    CELL,
    CONTENT_WIDTH,
    NORMAL,
    Cell,
    PdfBuilder,
    Style,
    pdf_string,
    text_width,
    unicode_string,
    wrap,
)
from fwaudit.reports.pdf_report import pdf_report
from fwaudit.reports.view import ReportData

from .conftest import hostile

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
    assert pdf_string("≤") == b"(<=)"
    assert pdf_string("«x»") == b"(\\253x\\273)"
    assert unicode_string("é") == b"<FEFF00E9>"


def test_text_width_uses_published_metrics() -> None:
    assert text_width("A i", Style(10)) == (667 + 278 + 222) / 100
    assert text_width("A", Style(10, bold=True)) == 7.22
    assert text_width("é", Style(10)) == 5.56


def test_wrap() -> None:
    width = text_width("un deux")
    assert wrap("un deux trois", width) == ["un deux", "trois"]
    assert wrap("", 100) == [""]
    assert wrap("a\n\nb", 100) == ["a", "", "b"]
    assert "".join(wrap("abcdefghij", 20)) == "abcdefghij"
    assert all(text_width(line) <= 20 for line in wrap("abcdefghij", 20))
    assert wrap("a mmmmmm", text_width("mmmm")) == ["a", "mmmm", "mm"]
    assert wrap("mm", 0.1) == ["m", "m"]
    # Une espace insécable ne coupe pas la ligne.
    assert wrap("un «\u00a0deux\u00a0»", text_width("un «")) != ["un «", "deux", "»"]


def test_empty_builder_produces_one_valid_page() -> None:
    data = PdfBuilder("Vide").build(created=CREATED)
    check_structure(data)
    assert b"/Count 1" in data and b"/Outlines" not in data
    assert b"page 1 / 1" in page_texts(data)[0]


def test_builder_paginates_and_styles() -> None:
    pdf = PdfBuilder("Long")
    pdf.space(10)  # ignoré : aucune page encore
    pdf.part()
    pdf.bookmark("Début")
    pdf.heading("Titre", Style(13, bold=True))
    for number in range(200):
        pdf.text(f"ligne {number}", Style(color=(1, 0, 0)) if number == 0 else NORMAL)
    pdf.part()
    pdf.bookmark("Fin")
    data = pdf.build(created=CREATED)
    check_structure(data)
    pages = page_texts(data)
    assert len(pages) == len(pdf.pages) > 1
    assert f"/Count {len(pages)} >>".encode() in data
    assert b"1.000 0.000 0.000 rg" in pages[0]
    assert b"/F2 13 Tf" in pages[0]
    assert f"page {len(pages)} / {len(pages)}".encode() in pages[-1]
    assert pdf.bookmarks == [("Début", 0), ("Fin", len(pages) - 1)]
    assert data.count(b"/Dest [") == 2 and b"/PageMode /UseOutlines" in data


def test_table_repeats_its_header_and_splits_tall_rows() -> None:
    pdf = PdfBuilder("Tableau")
    tall = "\n".join(f"mot{i}" for i in range(150))
    rows = [[Cell("a"), Cell("b")]] * 60 + [[Cell(tall), Cell("fin")]]
    pdf.table(("Un", "Deux"), rows, (0.5, 0.5))
    pages = page_texts(pdf.build(created=CREATED))
    assert len(pages) >= 4
    assert all(b"(Un)" in page for page in pages)
    text = b"".join(pages)
    assert all(text.count(f"(mot{i})".encode()) == 1 for i in range(150))
    # Rien n'est écrit dans la marge basse.
    heights = [float(m[1]) for m in re.finditer(rb"Tf [\d.]+ ([\d.]+) Td \((?:mot|a|b)", text)]
    assert min(heights) >= BOTTOM
    # Une ligne qui ne trouve plus la place d'une ligne de texte commence sur la page suivante.
    pdf = PdfBuilder("Bas de page")
    pdf.new_page()
    pdf._y = BOTTOM + 5
    pdf._row([Cell("x")], [["x"]], [CONTENT_WIDTH], [])
    assert len(pdf.pages) == 2 and CELL.size == 8


def test_report_structure_and_content(data: ReportData) -> None:
    content = pdf_report(data)
    check_structure(content)
    text = b"".join(page_texts(content))
    assert b"(Rapport d'audit)" in text and b"ANSSI-FLT-001" in text
    assert b"\\340 v\\351rifier" in text  # « à vérifier » en WinAnsi
    assert b"/CreationDate (D:20261220090500Z)" in content
    assert content.count(b"/Dest [") == 3
    assert b"remplac\\351s par" not in text
    assert pdf_report(data) == content  # déterministe


def test_report_escapes_hostile_values_and_reports_lost_characters(data: ReportData) -> None:
    text = b"".join(page_texts(pdf_report(hostile(data))))
    assert b"\\(a\\) \\\\ b ?" in text
    assert b"remplac\\351s par" in text
