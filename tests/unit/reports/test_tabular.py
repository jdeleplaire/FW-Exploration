"""Plan d'action CSV et résultat JSON."""

import csv
import io
from dataclasses import replace

import pytest

from fwaudit.audit.result import AuditResult
from fwaudit.reports.plan import COLUMNS
from fwaudit.reports.tabular import csv_report, json_report, neutralize
from fwaudit.reports.view import FollowUp, ReportData

from .conftest import FORMULA, hostile

NAMES = [name for name, _width in COLUMNS]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+33", "'+33"),
        ("-x", "'-x"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("\n=1", "'\n=1"),
        ("  =1+1", "'  =1+1"),
        ("\uff1d1+1", "'\uff1d1+1"),
        ("normal", "normal"),
        ("a=b", "a=b"),
        ("", ""),
    ],
)
def test_neutralize(value: str, expected: str) -> None:
    assert neutralize(value) == expected


def rows(content: bytes) -> list[dict[str, str]]:
    assert content.startswith(b"\xef\xbb\xbf")
    table = list(csv.reader(io.StringIO(content.decode("utf-8-sig")), delimiter=";"))
    assert table[0] == NAMES
    return [dict(zip(NAMES, row, strict=True)) for row in table[1:]]


def test_csv_report(data: ReportData) -> None:
    found = rows(csv_report(data))
    assert len(found) == len(data.result.findings)
    first = found[0]
    assert first["Gravité"] == "Critique" and first["Contrôle"] == "ANSSI-FLT-001"
    assert first["Élément"] == "tout-ouvert" and first["Suivi"] == "À traiter"
    assert "Action : autoriser" in first["Preuve"] and "ligne" in first["Emplacement"]
    assert first["Responsable"] == first["Échéance"] == ""
    assert any("(référence à vérifier)" in row["Référence"] for row in found)


def test_csv_neutralizes_formulas_and_keeps_tracking(data: ReportData) -> None:
    first = rows(csv_report(hostile(data)))[0]
    assert first["Élément"] == "'" + FORMULA
    assert first["Suivi"] == "En cours" and first["Commentaire"] == "'+1  "


def test_finding_without_source(data: ReportData) -> None:
    bare = data.result.findings[0].model_copy(update={"source": None})
    only = replace(data, result=data.result.model_copy(update={"findings": (bare,)}))
    up = {(bare.rule_id, bare.element_id): FollowUp("À traiter", expired=True)}
    row = rows(csv_report(replace(only, follow_ups=up)))[0]
    assert row["Emplacement"] == "" and row["Suivi"] == "À traiter (exception échue)"


def test_json_report_round_trips(data: ReportData) -> None:
    assert AuditResult.model_validate_json(json_report(data)) == data.result
