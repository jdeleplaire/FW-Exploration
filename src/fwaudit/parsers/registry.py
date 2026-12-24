"""Registre des parseurs et détection automatique du format (contenu, jamais extension)."""

from __future__ import annotations

from fwaudit.core.errors import ValidationError
from fwaudit.parsers.base import Parser
from fwaudit.parsers.checkpoint import CheckpointParser, GaiaParser
from fwaudit.parsers.cisco import AsaParser, FmcParser
from fwaudit.parsers.fortinet import FortiosParser
from fwaudit.parsers.juniper import JunosParser
from fwaudit.parsers.paloalto import PanosParser
from fwaudit.parsers.panorama import PanoramaParser

PARSERS: tuple[Parser, ...] = (
    PanoramaParser(),
    PanosParser(),
    FortiosParser(),
    FmcParser(),  # avant Check Point, qui accepte toute archive
    CheckpointParser(),
    GaiaParser(),
    AsaParser(),
    JunosParser(),
)


def detect_parser(data: bytes) -> Parser:
    """Retourne le parseur qui reconnaît ``data``.

    Raises:
        ValidationError: aucun parseur ne reconnaît le contenu.
    """
    for parser in PARSERS:
        if parser.detect(data):
            return parser
    msg = "format de configuration non reconnu"
    raise ValidationError(msg)


def get_parser(name: str) -> Parser:
    """Retourne le parseur nommé ``name``.

    Raises:
        ValidationError: parseur inconnu.
    """
    for parser in PARSERS:
        if parser.name == name:
            return parser
    msg = f"parseur inconnu : {name}"
    raise ValidationError(msg)
