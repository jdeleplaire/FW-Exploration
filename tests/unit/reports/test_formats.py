"""Tests du choix de format de rapport."""

from fwaudit.audit.result import AuditResult
from fwaudit.reports.formats import ReportFormat, render_report
from fwaudit.reports.view import build_view, reference_text

from .conftest import INFO


def test_every_format_is_rendered(result: AuditResult) -> None:
    expected = {
        ReportFormat.HTML: (b"<!DOCTYPE html>", "text/html; charset=utf-8"),
        ReportFormat.PDF: (b"%PDF-", "application/pdf"),
        ReportFormat.CSV: (b"\xef\xbb\xbf", "text/csv; charset=utf-8"),
        ReportFormat.JSON: (b"{", "application/json"),
    }
    for report_format, (start, media_type) in expected.items():
        report = render_report(result, INFO, report_format)
        assert report.content.startswith(start)
        assert report.media_type == media_type
        assert report.extension == report_format.value


def test_view(result: AuditResult) -> None:
    view = build_view(result, INFO)
    assert [label for _s, label, _c in view.summary] == [
        "Critique",
        "Élevée",
        "Moyenne",
        "Faible",
        "Information",
    ]
    # 32 règles livrées, dont 10 propres à Fortinet, Check Point et Cisco, non applicables à PAN-OS.
    assert view.counts.total == 32 and view.counts.applicable == 22
    assert view.counts.with_findings == 19 and view.counts.errors == 0
    assert len(view.to_verify) == 22
    reference = result.findings[0].reference.model_copy(update={"section": None, "version": None})
    assert reference_text(reference) == reference.document
