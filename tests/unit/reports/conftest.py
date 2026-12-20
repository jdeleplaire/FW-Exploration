"""Résultat d'audit de référence pour les tests de rapports."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from fwaudit.audit.engine import evaluate
from fwaudit.audit.loader import load_packs
from fwaudit.audit.result import AuditResult
from fwaudit.reports.view import ReportInfo

from ..audit.conftest import AUDIT_CASES, NOW, RULES, parse_file

INFO = ReportInfo(
    "Rapport d'audit", "audit_cases.xml", datetime(2026, 12, 20, 9, 5, tzinfo=UTC), "auditeur"
)


@pytest.fixture(scope="session")
def result() -> AuditResult:
    """Audit de la fixture d'audit par les packs livrés."""
    return evaluate(parse_file(AUDIT_CASES), load_packs(RULES), now=NOW)


def with_hostile_names(result: AuditResult) -> AuditResult:
    """Copie dont le premier constat porte des valeurs hostiles (balisage, formule, PDF)."""
    first = result.findings[0].model_copy(
        update={
            "element_name": '=HYPERLINK("x")',
            "message": "<script>alert(1)</script> (a) \\ b ≠ c",
        }
    )
    return result.model_copy(update={"findings": (first, *result.findings[1:])})
