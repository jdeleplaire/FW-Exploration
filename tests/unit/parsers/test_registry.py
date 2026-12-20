"""Tests du registre des parseurs (détection par le contenu)."""

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.parsers.registry import detect_parser, get_parser
from tests.unit.parsers.paloalto.conftest import fixture_bytes


def test_detect_parser_by_content() -> None:
    assert detect_parser(fixture_bytes("single_vsys.xml")).name == "paloalto.panos"
    with pytest.raises(ValidationError, match="non reconnu"):
        detect_parser(b"hostname example\n")


def test_get_parser_by_name() -> None:
    assert get_parser("paloalto.panos").label.startswith("Palo Alto")
    with pytest.raises(ValidationError, match="inconnu"):
        get_parser("inconnu")
