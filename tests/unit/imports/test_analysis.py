"""Tests de l'analyse bornée : délai coopératif, nombre d'éléments, erreurs sans détail."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.core.deadline import check_deadline, deadline
from fwaudit.core.errors import ValidationError
from fwaudit.imports import analysis
from fwaudit.parsers.base import ParseRequest

FIXTURE = Path("tests/fixtures/synthetic/parsers/paloalto/multi_vsys.xml")
PARSER = "paloalto.panos"


def _request(data: bytes, **options: int) -> ParseRequest:
    return ParseRequest(data, "c.xml", datetime(2026, 6, 1, tzinfo=UTC), bytes(32), **options)


def test_analyse_fixture() -> None:
    result = analysis.analyse(PARSER, _request(FIXTURE.read_bytes()), timeout_seconds=60)
    assert result.document.meta.parser == PARSER


def test_hostile_and_unknown_inputs_are_refused() -> None:
    hostile = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><config>&a;</config>'
    with pytest.raises(ValidationError, match="DOCTYPE"):
        analysis.analyse(PARSER, _request(hostile), timeout_seconds=60)
    with pytest.raises(ValidationError, match="inconnu"):
        analysis.analyse("inconnu", _request(b"x"), timeout_seconds=60)


def test_too_many_elements() -> None:
    data = b"<config>" + b"<a/>" * 50 + b"</config>"
    with pytest.raises(ValidationError, match="plus de 10 éléments"):
        analysis.analyse(PARSER, _request(data, max_elements=10), timeout_seconds=60)


def test_deadline_stops_the_analysis() -> None:
    with pytest.raises(ValidationError, match="délai dépassé"):
        analysis.analyse(PARSER, _request(FIXTURE.read_bytes()), timeout_seconds=-1)
    check_deadline()  # le délai ne survit pas à l'analyse


def test_deadline_is_nested() -> None:
    with deadline(60):
        with deadline(0):
            time.sleep(0.001)
            with pytest.raises(ValidationError):
                check_deadline()
        check_deadline()


def test_internal_error_has_no_detail(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(_name: str) -> object:
        raise RuntimeError("extrait sensible du fichier")

    monkeypatch.setattr(analysis, "get_parser", boom)
    with caplog.at_level(logging.DEBUG), pytest.raises(ValidationError) as error:
        analysis.analyse(PARSER, _request(b"x"), timeout_seconds=60)
    assert str(error.value) == analysis.INTERNAL_ERROR
    assert error.value.__cause__ is None
    assert "extrait" not in caplog.text
