"""Choix du format, et propriétés communes à tous les formats."""

import tempfile

import pytest

from fwaudit.reports.formats import ReportFormat, render_report
from fwaudit.reports.view import ReportData

from .conftest import hostile

OFFICE = "application/vnd.openxmlformats-officedocument."
EXPECTED = {
    ReportFormat.PDF: (b"%PDF-", "application/pdf"),
    ReportFormat.DOCX: (b"PK\x03\x04", OFFICE + "wordprocessingml.document"),
    ReportFormat.XLSX: (b"PK\x03\x04", OFFICE + "spreadsheetml.sheet"),
    ReportFormat.CSV: (b"\xef\xbb\xbf", "text/csv; charset=utf-8"),
    ReportFormat.HTML: (b"<!DOCTYPE html>", "text/html; charset=utf-8"),
    ReportFormat.JSON: (b"{", "application/json"),
}


def _refuse(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("fichier temporaire interdit")


@pytest.mark.parametrize("report_format", ReportFormat)
def test_every_format_is_rendered_in_memory(
    data: ReportData, report_format: ReportFormat, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("mkstemp", "mkdtemp", "TemporaryFile", "NamedTemporaryFile"):
        monkeypatch.setattr(tempfile, name, _refuse)
    start, media_type = EXPECTED[report_format]
    for source in (data, hostile(data)):
        report = render_report(source, report_format)
        assert report.content.startswith(start)
        assert report.media_type == media_type
        assert report.extension == report_format.value
