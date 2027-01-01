"""Tests du rapport HTML autonome."""

import re

from fwaudit.reports.html import html_report
from fwaudit.reports.view import ReportData

from .conftest import hostile


def test_html_report_is_self_contained(data: ReportData) -> None:
    text = html_report(data).decode("utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "default-src 'none'" in text
    assert "<script" not in text.lower()
    # Aucune ressource externe : ni lien, ni image, ni adresse.
    assert not re.search(r"<(link|img|iframe|object|embed|a)\b", text)
    assert "http://" not in text and "https://" not in text
    assert "src=" not in text


def test_html_report_content(data: ReportData) -> None:
    text = html_report(data).decode("utf-8")
    assert "audit_cases.xml" in text and "par auditeur" in text
    assert '<th scope="row" class="sev-critical">Critique</th>' in text
    assert "<h2>Méthode et limites</h2>" in text and "faits non analysés" in text


def test_html_escapes_imported_values(data: ReportData) -> None:
    text = html_report(hostile(data)).decode("utf-8")
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
