"""Outils communs aux tests Panorama : fixtures synthétiques et accès aux éléments."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.model.policy import Context, Device
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.panorama import PanoramaParser

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "panorama"
KEY = bytes(range(32))
IMPORTED_AT = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)


def parse_bytes(data: bytes, filename: str = "panorama.xml") -> ParseResult:
    """Analyse ``data`` avec la clé d'empreinte de test."""
    return PanoramaParser().parse(ParseRequest(data, filename, IMPORTED_AT, KEY))


def fixture_text(name: str = "panorama.xml") -> str:
    """Contenu d'une fixture synthétique."""
    return (FIXTURES / name).read_text(encoding="utf-8")


def device(result: ParseResult, name: str) -> Device:
    """Équipement nommé ``name``."""
    return next(d for d in result.document.devices if d.name == name)


def context(result: ParseResult, device_name: str, name: str) -> Context:
    """Contexte ``name`` de l'équipement ``device_name``."""
    return next(c for c in device(result, device_name).contexts if c.name == name)


@pytest.fixture(scope="module")
def panorama() -> ParseResult:
    """Analyse de l'export Panorama synthétique."""
    return parse_bytes(fixture_text().encode())
