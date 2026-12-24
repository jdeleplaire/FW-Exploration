"""Petites configurations Junos construites dans les tests (données synthétiques)."""

from __future__ import annotations

from pathlib import Path

from fwaudit.model.document import NirDocument
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.juniper import JunosParser
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.juniper import JunosRenderer
from tests.unit.parsers.cisco.helpers import request

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "juniper"
PAIR = "security policies from-zone trust to-zone untrust policy"
GLOBAL = "security policies global policy"

# Deux zones et leurs interfaces, socle des petites configurations.
BASE = (
    "interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/24",
    "interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24",
    "security zones security-zone untrust interfaces ge-0/0/0.0",
    "security zones security-zone trust interfaces ge-0/0/1.0",
)


def parse(text: str | bytes) -> ParseResult:
    data = text if isinstance(text, bytes) else text.encode()
    return JunosParser().parse(request(data, "junos.txt"))


def junos(*statements: str) -> ParseResult:
    """Analyse des instructions, écrites sans leur « set »."""
    return parse("".join(f"set {statement}\n" for statement in (*BASE, *statements)))


def policy(name: str, *tails: str, where: str = PAIR) -> list[str]:
    """Politique acceptant tout, complétée ou restreinte par ``tails``."""
    given = {" ".join(tail.split()[:2]) for tail in tails}
    basis = [
        f"match {key} any"
        for key in ("source-address", "destination-address", "application")
        if f"match {key}" not in given
    ]
    actions = {"then permit", "then deny", "then reject"}
    basis += [] if given & actions else ["then permit"]
    return [f"{where} {name} {tail}" for tail in (*basis, *tails)]


def fixture(name: str) -> ParseResult:
    return parse((FIXTURES / name).read_bytes())


def render(document: NirDocument) -> RenderResult:
    return JunosRenderer().render(document)
