"""Outils des tests de conversion : lecture en mémoire des configurations synthétiques."""

from __future__ import annotations

from pathlib import Path

from fwaudit.model.document import NirDocument
from fwaudit.parsers.registry import detect_parser

from ..parsers.cisco.helpers import request

FIXTURES = Path("tests/fixtures/synthetic/parsers")


def read(data: bytes, filename: str) -> NirDocument:
    """Analyse sans sous-processus (la relecture isolée est testée en intégration)."""
    return detect_parser(data).parse(request(data, filename)).document


def load(path: str) -> NirDocument:
    """NIR d'une configuration synthétique."""
    return read((FIXTURES / path).read_bytes(), Path(path).name)
