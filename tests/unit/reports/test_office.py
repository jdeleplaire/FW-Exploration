"""Rapport Word et plan d'action Excel, relus dans leur format."""

import io
import zipfile
from dataclasses import replace

import pytest
from docx import Document
from lxml import etree

from fwaudit.reports import excel
from fwaudit.reports.excel import CELL_MAX, TRUNCATED, excel_report
from fwaudit.reports.plan import COLUMNS
from fwaudit.reports.view import ReportData
from fwaudit.reports.word import word_report

from .conftest import FORMULA, INFO, hostile, with_result

MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def members(content: bytes) -> dict[str, bytes]:
    """Fichiers de l'archive ; ni macro, ni lien externe, ni objet embarqué."""
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        found = {name: archive.read(name) for name in archive.namelist()}
    for name, part in found.items():
        assert "vba" not in name.lower() and "embeddings" not in name and "external" not in name
        assert b'TargetMode="External"' not in part
    return found


def sheets(content: bytes) -> list[list[dict[int, str]]]:
    """Cellules de chaque feuille, par ligne puis colonne ; aucune formule."""
    found = members(content)
    strings = ["".join(item.itertext()) for item in etree.fromstring(found["xl/sharedStrings.xml"])]
    result = []
    for number in (1, 2, 3):
        part = found[f"xl/worksheets/sheet{number}.xml"]
        assert b"<f>" not in part and b"<hyperlink" not in part
        rows = []
        for row in etree.fromstring(part).iter(f"{MAIN}row"):
            cells = {}
            for index, cell in enumerate(row):
                value = cell.findtext(f"{MAIN}v")
                if value is not None:
                    cells[index] = strings[int(value)] if cell.get("t") == "s" else value
            rows.append(cells)
        result.append(rows)
    return result


def test_word_report(data: ReportData) -> None:
    content = word_report(data)
    members(content)
    document = Document(io.BytesIO(content))
    titles = [p.text for p in document.paragraphs if p.style and p.style.name == "Heading 1"]
    assert titles == ["Synthèse pour la direction", "Détail technique", "Méthode et limites"]
    assert document.core_properties.author == "fwaudit"
    assert document.core_properties.title == "Rapport d'audit — Siège"
    cells = [c.text for t in document.tables for row in t.rows for c in row.cells]
    assert "Critique" in cells and "audit_cases.xml (configuration n° 3, analyse n° 4)" in cells


def test_word_keeps_hostile_text_as_text(data: ReportData) -> None:
    source = replace(hostile(data), info=replace(INFO, project="<b>&\x01"))
    document = Document(io.BytesIO(word_report(source)))
    text = "\n".join(c.text for t in document.tables for row in t.rows for c in row.cells)
    assert "<script>alert(1)</script> (a) \\ b ≠ c" in text
    assert "<b>& " in text


def test_excel_report(data: ReportData) -> None:
    summary, plan, controls = sheets(excel_report(data))
    facts = {row[0]: row[1] for row in summary}
    assert facts["Projet"] == "Siège" and facts["Contrôles indéterminés"] == "2"
    assert facts["Score sur 100"].isdecimal() and "Attention" not in facts
    assert list(plan[0].values()) == [name for name, _width in COLUMNS]
    assert len(plan) == len(data.result.findings) + 1
    assert len(controls) == len(data.result.controls) + 1


def test_excel_writes_formulas_as_text(data: ReportData) -> None:
    _summary, plan, _controls = sheets(excel_report(hostile(data)))
    assert plan[1][7] == FORMULA
    assert plan[1][14] == "+1  "


def test_excel_limits_are_reported(data: ReportData, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(excel, "ROWS_MAX", 2)
    first = data.result.findings[0].model_copy(update={"message": "x" * (CELL_MAX + 1)})
    long = with_result(data, findings=(first, *data.result.findings[1:]), controls=())
    long = replace(
        with_result(long, controls=data.result.controls),
        info=replace(INFO, working_copy=True, stale=True),
    )
    summary, plan, _controls = sheets(excel_report(long))
    assert [row[1][:11] for row in summary if row[0] == "Attention"] == [
        "Analyse d'u",
        "Copie modif",
        "Plan limité",
    ]
    assert len(plan) == 3
    assert len(plan[1][8]) == CELL_MAX and plan[1][8].endswith(TRUNCATED)


def test_excel_without_findings(data: ReportData) -> None:
    summary, plan, _controls = sheets(excel_report(with_result(data, findings=(), controls=())))
    assert {row[0]: row[1] for row in summary}["Score sur 100"] == "non calculable"
    assert len(plan) == 1
