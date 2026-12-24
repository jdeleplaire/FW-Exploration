"""Outils communs aux tests FortiOS : fixtures synthétiques et accès aux éléments."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from fwaudit.model.policy import Context
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.fortinet import FortiosParser

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "fortinet"
KEY = bytes(range(32))
IMPORTED_AT = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)


def parse_bytes(data: bytes, filename: str = "fortigate.conf") -> ParseResult:
    """Analyse ``data`` avec la clé d'empreinte de test."""
    return FortiosParser().parse(ParseRequest(data, filename, IMPORTED_AT, KEY))


def parse_text(text: str) -> ParseResult:
    """Analyse un texte CLI."""
    return parse_bytes(text.encode())


def fixture_text(name: str = "fortigate.conf") -> str:
    """Contenu d'une fixture synthétique."""
    return (FIXTURES / name).read_text(encoding="utf-8")


def context(result: ParseResult, name: str = "root") -> Context:
    """Contexte (VDOM) ``name`` du premier équipement."""
    return next(c for c in result.document.devices[0].contexts if c.name == name)


def features(result: ParseResult) -> list[str]:
    """Fonctionnalités citées par le rapport."""
    return [issue.feature for issue in result.report.issues]


@pytest.fixture(scope="module")
def fortigate() -> ParseResult:
    """Analyse de la sauvegarde mono-VDOM synthétique."""
    return parse_text(fixture_text())


@pytest.fixture(scope="module")
def multi_vdom() -> ParseResult:
    """Analyse de la sauvegarde multi-VDOM synthétique."""
    return parse_text(fixture_text("multi_vdom.conf"))
