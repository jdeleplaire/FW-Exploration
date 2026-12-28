"""Rapports de conversion : contenu commun, neutralisation, troncature du PDF."""

from __future__ import annotations

import csv
import io
import re
import zlib

import pytest

from fwaudit.conversion.engine import convert
from fwaudit.conversion.result import ConversionResult
from fwaudit.model.base import Vendor
from fwaudit.reports import pdf
from fwaudit.reports.conversion import CSV_COLUMNS, conversion_report, rows
from fwaudit.reports.formats import ReportFormat

from ..conversion.helpers import load, read
from .conftest import INFO


@pytest.fixture(scope="module")
def conversion() -> ConversionResult:
    """Conversion avec points bloquants, règles ouvrantes et règles absentes."""
    document = load("checkpoint/management_export.json")
    return convert(document, document.devices[0].id, Vendor.CISCO, read).result


def _hostile(result: ConversionResult) -> ConversionResult:
    context = result.contexts[0]
    row = context.rules[0]
    assert row.source is not None
    view = row.source.model_copy(update={"name": "=1+1<script>alert(1)</script>"})
    first = row.model_copy(update={"source": view})
    changed = context.model_copy(update={"rules": (first, *context.rules[1:])})
    return result.model_copy(update={"contexts": (changed, *result.contexts[1:])})


def test_html_report(conversion: ConversionResult) -> None:
    report = conversion_report(_hostile(conversion), INFO, ReportFormat.HTML)
    text = report.content.decode()
    assert "<script" not in text and "&lt;script&gt;" in text
    assert "Check Point vers Cisco ASA" in text and "peut ouvrir du trafic" in text
    assert "Points à reprendre" in text and conversion.sha256 in text
    assert report.media_type.startswith("text/html") and report.extension == "html"


def test_csv_report(conversion: ConversionResult) -> None:
    report = conversion_report(_hostile(conversion), INFO, ReportFormat.CSV)
    lines = list(csv.reader(io.StringIO(report.content.decode("utf-8-sig")), delimiter=";"))
    assert tuple(lines[0]) == CSV_COLUMNS
    assert len(lines) == 1 + len(conversion.report.issues) + len(list(rows(conversion)))
    assert any(line[5].startswith("'=1+1") for line in lines[1:])


def test_json_report(conversion: ConversionResult) -> None:
    report = conversion_report(conversion, INFO, ReportFormat.JSON)
    assert ConversionResult.model_validate_json(report.content) == conversion


def _pdf_text(content: bytes) -> str:
    streams = re.findall(rb"/FlateDecode >>\nstream\n(.*?)\nendstream", content, re.DOTALL)
    return b"".join(zlib.decompress(stream) for stream in streams).decode("cp1252")


def test_pdf_report(conversion: ConversionResult, monkeypatch: pytest.MonkeyPatch) -> None:
    content = conversion_report(conversion, INFO, ReportFormat.PDF).content
    assert content.startswith(b"%PDF-")
    assert "peut ouvrir du trafic" in _pdf_text(content) and "tronqu" not in _pdf_text(content)
    monkeypatch.setattr(pdf, "MAX_PAGES", 2)
    short = conversion_report(conversion, INFO, ReportFormat.PDF).content
    assert "Rapport PDF tronqu" in _pdf_text(short)
