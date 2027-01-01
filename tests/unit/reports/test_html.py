"""Tests du rapport HTML autonome."""

import re

from fwaudit.audit.result import AuditResult, Status
from fwaudit.reports.html import html_report

from .conftest import INFO, with_hostile_names


def test_html_report_is_self_contained(result: AuditResult) -> None:
    text = html_report(result, INFO).decode("utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "default-src 'none'" in text
    assert "<script" not in text.lower()
    # Aucune ressource externe : ni lien, ni image, ni adresse.
    assert not re.search(r"<(link|img|iframe|object|embed)\b", text)
    assert "http://" not in text and "https://" not in text
    assert "src=" not in text


def test_html_report_content(result: AuditResult) -> None:
    text = html_report(result, INFO).decode("utf-8")
    assert "audit_cases.xml" in text
    assert "Constats (20)" in text
    assert "référence à vérifier" in text
    assert "Références à vérifier" in text
    assert "faits non analysés" in text
    assert text.count('class="finding finding-') == 20
    assert "2 éléments indéterminés" in text and "Non conforme" in text
    assert "par auditeur" in text


def test_html_escapes_imported_values(result: AuditResult) -> None:
    text = html_report(with_hostile_names(result), INFO).decode("utf-8")
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_html_reports_rule_errors_and_empty_results(result: AuditResult) -> None:
    failed = result.controls[0].model_copy(
        update={
            "status": Status.UNDETERMINED,
            "error": "ValueError : boum",
            "reference_a_verifier": False,
        }
    )
    empty = result.model_copy(update={"findings": (), "notes": (), "controls": (failed,)})
    text = html_report(empty, INFO).decode("utf-8")
    assert "Règles non évaluées" in text and "ValueError : boum" in text
    assert "1 en erreur" in text
    assert "Aucun constat." in text
    assert "Références à vérifier" not in text
