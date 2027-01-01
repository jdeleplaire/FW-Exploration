"""Données de rapport de référence."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime

import pytest

from fwaudit.audit.engine import evaluate
from fwaudit.audit.loader import load_packs
from fwaudit.audit.result import AuditResult
from fwaudit.audit.rules import Severity
from fwaudit.reports.view import FollowUp, ReportData, ReportInfo

from ..audit.conftest import AUDIT_CASES, NOW, RULES, parse_file

INFO = ReportInfo(
    "Rapport d'audit",
    "Siège",
    "audit_cases.xml",
    datetime(2026, 12, 20, 9, 5, tzinfo=UTC),
    "auditeur",
    "(configuration n° 3, analyse n° 4)",
)
WEIGHTS = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
FORMULA = '=HYPERLINK("x")'
EXCEPTION = FollowUp("Exception", "vu", "Banc de test isolé", date(2027, 3, 1), excepted=True)


@pytest.fixture(scope="session")
def result() -> AuditResult:
    """Audit de la fixture d'audit par les packs livrés."""
    return evaluate(parse_file(AUDIT_CASES), load_packs(RULES), now=NOW)


@pytest.fixture(scope="session")
def data(result: AuditResult) -> ReportData:
    """Rapport sans aucun suivi."""
    return ReportData(INFO, result, WEIGHTS)


def with_result(data: ReportData, **changes: object) -> ReportData:
    """Copie dont le résultat est modifié."""
    return replace(data, result=data.result.model_copy(update=changes))


def excepted(data: ReportData, rule_id: str) -> ReportData:
    """Copie dont tous les constats d'un contrôle sont sous exception."""
    found = {(f.rule_id, f.element_id): EXCEPTION for f in data.result.findings}
    return replace(data, follow_ups={k: v for k, v in found.items() if k[0] == rule_id})


def hostile(data: ReportData) -> ReportData:
    """Copie dont le premier constat porte balisage, formule, échappements et contrôles."""
    first = data.result.findings[0].model_copy(
        update={
            "element_name": FORMULA,
            "message": "<script>alert(1)</script> (a) \\ b ≠ c\x00\u202e",
        }
    )
    return replace(
        with_result(data, findings=(first, *data.result.findings[1:])),
        follow_ups={(first.rule_id, first.element_id): FollowUp("En cours", "+1\x0b\ufffe")},
    )
