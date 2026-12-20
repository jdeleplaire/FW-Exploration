"""Tests des fonctions pures du service d'import."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.imports.service import (
    DEFAULT_FILENAME,
    FILENAME_MAX,
    blob_context,
    clean_filename,
    document_stats,
)
from fwaudit.parsers.base import ParseRequest
from fwaudit.parsers.paloalto import PanosParser

FIXTURES = Path("tests/fixtures/synthetic/parsers/paloalto")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("running-config.xml", "running-config.xml"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\x\\conf.xml", "conf.xml"),
        ("a\x00b\r\nc.xml", "abc.xml"),
        ("", DEFAULT_FILENAME),
        (None, DEFAULT_FILENAME),
        ("/", DEFAULT_FILENAME),
        ("\u202ecod.xml", "cod.xml"),
    ],
)
def test_clean_filename(raw: str | None, expected: str) -> None:
    assert clean_filename(raw) == expected


def test_clean_filename_is_bounded() -> None:
    assert len(clean_filename("x" * 1000)) == FILENAME_MAX


def test_blob_context_binds_digest() -> None:
    assert blob_context("ab") == "config-import:ab"


def test_document_stats() -> None:
    data = (FIXTURES / "single_vsys.xml").read_bytes()
    request = ParseRequest(data, "s.xml", datetime(2026, 6, 1, tzinfo=UTC), bytes(32))
    result = PanosParser().parse(request)
    stats = document_stats(result.document, result.report)
    assert stats["devices"] == 1
    assert stats["contexts"] == 1
    assert stats["security_rules"] > 0
    assert stats["nat_rules"] > 0
    assert set(stats["issues"]) == {"info", "warning", "loss", "blocking"}
    assert stats["issues"]["blocking"] >= 1
    assert sum(stats["issues"].values()) == len(result.report.issues)
