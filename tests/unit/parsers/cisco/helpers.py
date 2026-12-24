"""Petites configurations Cisco construites dans les tests (données synthétiques)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fwaudit.model.document import NirDocument, iter_elements
from fwaudit.model.objects import RefList
from fwaudit.model.policy import Context, NatRule, SecurityRule
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.cisco import AsaParser, FmcParser
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.cisco import AsaRenderer

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "cisco"
AT = datetime(2026, 12, 24, tzinfo=UTC)
KEY = bytes(range(32))
Json = dict[str, Any]

# Deux interfaces nommées, socle des petites configurations.
BASE = """hostname fw-test
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 192.0.2.1 255.255.255.0
"""
BINDING = "access-group politique in interface inside\n"


def request(data: bytes, name: str = "running-config.txt") -> ParseRequest:
    return ParseRequest(data, name, AT, KEY)


def parse(text: str) -> ParseResult:
    return AsaParser().parse(request(text.encode()))


def fixture(name: str) -> ParseResult:
    return AsaParser().parse(request((FIXTURES / name).read_bytes()))


def parse_fmc(value: Any) -> ParseResult:
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    return FmcParser().parse(request(data, "export.json"))


def render(document: NirDocument) -> RenderResult:
    return AsaRenderer().render(document)


def features(result: ParseResult | RenderResult) -> set[str]:
    return {issue.feature for issue in result.report.issues}


def context(result: ParseResult, position: int = 0) -> Context:
    contexts = [c for device in result.document.devices for c in device.contexts]
    return contexts[position]


def rules(ctx: Context) -> dict[str, SecurityRule]:
    return {rule.name: rule for base in ctx.rulebases for rule in base.rules}


def nat_rules(ctx: Context) -> dict[str, NatRule]:
    return {rule.name: rule for base in ctx.nat_rulebases for rule in base.rules}


def names(ctx: Context, refs: RefList | str | None) -> Any:
    """Noms désignés par une liste de références, ou par une référence."""
    known = {element.id: element.name for element in iter_elements(ctx)}
    if refs is None or refs == "any":
        return refs
    return known[refs] if isinstance(refs, str) else [known[ref] for ref in refs]


def ace(*entries: str, extra: str = "") -> ParseResult:
    """Politique « politique » appliquée en entrée de « inside »."""
    lines = "".join(f"access-list politique {entry}\n" for entry in entries)
    return parse(BASE + extra + lines + BINDING)


def with_context(document: NirDocument, **update: Any) -> NirDocument:
    """Copie de ``document`` dont le premier contexte est modifié."""
    device = document.devices[0]
    contexts = (device.contexts[0].model_copy(update=update), *device.contexts[1:])
    devices = (device.model_copy(update={"contexts": contexts}), *document.devices[1:])
    return document.model_copy(update={"devices": devices})
