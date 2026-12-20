"""Tests des rapports CSV et JSON."""

import csv
import io

import pytest

from fwaudit.audit.result import AuditResult
from fwaudit.reports.tabular import CSV_COLUMNS, csv_report, json_report, neutralize

from .conftest import with_hostile_names


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+33", "'+33"),
        ("-x", "'-x"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("normal", "normal"),
        ("", ""),
    ],
)
def test_neutralize(value: str, expected: str) -> None:
    assert neutralize(value) == expected


def rows(data: bytes) -> list[list[str]]:
    assert data.startswith(b"\xef\xbb\xbf")
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig")), delimiter=";"))


def test_csv_report(result: AuditResult) -> None:
    table = rows(csv_report(result))
    assert tuple(table[0]) == CSV_COLUMNS
    assert len(table) == len(result.findings) + 1
    first = dict(zip(CSV_COLUMNS, table[1], strict=True))
    assert first["severite"] == "Critique"
    assert first["regle"] == "ANSSI-FLT-001"
    assert first["reference_a_verifier"] == "oui"
    assert first["element"] == "tout-ouvert"


def test_csv_neutralizes_formulas(result: AuditResult) -> None:
    table = rows(csv_report(with_hostile_names(result)))
    first = dict(zip(CSV_COLUMNS, table[1], strict=True))
    assert first["element"] == '\'=HYPERLINK("x")'


def test_json_report_round_trips(result: AuditResult) -> None:
    assert AuditResult.model_validate_json(json_report(result)) == result
