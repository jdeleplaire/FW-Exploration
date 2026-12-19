"""Outils communs aux tests PAN-OS : lecture des fixtures synthétiques et analyse."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.model.policy import Context
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto import PanosParser

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "paloalto"
KEY = bytes(range(32))
IMPORTED_AT = datetime(2026, 12, 19, 10, 0, tzinfo=UTC)


def parse_bytes(data: bytes, filename: str = "running-config.xml") -> ParseResult:
    """Analyse ``data`` avec la clé d'empreinte de test."""
    return PanosParser().parse(ParseRequest(data, filename, IMPORTED_AT, KEY))


def fixture_bytes(name: str) -> bytes:
    """Contenu d'une fixture synthétique."""
    return (FIXTURES / name).read_bytes()


def context(result: ParseResult, name: str) -> Context:
    """Contexte (vsys) nommé ``name`` du premier équipement."""
    return next(c for c in result.document.devices[0].contexts if c.name == name)


@pytest.fixture(scope="module")
def multi() -> ParseResult:
    """Analyse de la fixture multi-vsys."""
    return parse_bytes(fixture_bytes("multi_vsys.xml"), "multi_vsys.xml")


@pytest.fixture(scope="module")
def single() -> ParseResult:
    """Analyse de la fixture mono-vsys."""
    return parse_bytes(fixture_bytes("single_vsys.xml"), "single_vsys.xml")
