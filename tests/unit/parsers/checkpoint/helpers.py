"""Petits exports Check Point construits dans les tests (données synthétiques)."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fwaudit.model.document import NirDocument
from fwaudit.model.objects import RefList
from fwaudit.model.policy import Context, Device, SecurityRule
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.checkpoint import CheckpointParser, GaiaParser
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.checkpoint import CheckpointRenderer

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "synthetic" / "parsers" / "checkpoint"
AT = datetime(2026, 12, 20, tzinfo=UTC)
KEY = bytes(range(32))
Json = dict[str, Any]


def request(data: bytes, name: str = "export.json") -> ParseRequest:
    return ParseRequest(data, name, AT, KEY)


def parse(value: Any, name: str = "export.json") -> ParseResult:
    """Analyse un export donné comme valeur JSON ou comme octets."""
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    return CheckpointParser().parse(request(data, name))


def parse_gaia(text: str) -> ParseResult:
    return GaiaParser().parse(request(text.encode(), "gaia.txt"))


def render(document: NirDocument) -> RenderResult:
    return CheckpointRenderer().render(document)


def features(result: ParseResult | RenderResult) -> set[str]:
    return {issue.feature for issue in result.report.issues}


def obj(name: str, kind: str, **fields: Any) -> Json:
    """Objet dont l'identifiant est ``u-<nom>``."""
    return {"uid": f"u-{name}", "name": name, "type": kind, **fields}


def host(name: str, last: int) -> Json:
    return obj(name, "host", **{"ipv4-address": f"192.0.2.{last}"})


def rule(uid: str, **columns: Any) -> Json:
    """Règle d'accès ; ``install_on`` s'écrit ``install-on``."""
    fields = {key.replace("_", "-"): value for key, value in columns.items()}
    return {
        "uid": uid,
        "name": uid,
        "type": "access-rule",
        "action": "Accept",
        "enabled": True,
        "track": {"type": "Log"},
        **fields,
    }


def layer(name: str, *rules: Json, **meta: Any) -> Json:
    return {"uid": f"l-{name}", "name": name, "rulebase": list(rules), **meta}


def nat_rule(uid: str, **columns: Any) -> Json:
    fields = {key.replace("_", "-"): value for key, value in columns.items()}
    return {"uid": uid, "type": "nat-rule", "enabled": True, "method": "static", **fields}


def package(name: str, *layers: str, **fields: Any) -> Json:
    references = [{"uid": f"l-{item}", "name": item} for item in layers]
    return {
        "uid": f"p-{name}",
        "name": name,
        "type": "package",
        "access-layers": references,
        **fields,
    }


def export(*rules: Json, objects: tuple[Json, ...] = (), **extra: Any) -> Json:
    """Export d'une couche « Network », avec les services usuels."""
    services = [
        obj("https", "service-tcp", port="443"),
        obj("http", "service-tcp", port="80"),
        obj("web", "service-group", members=["u-http", "u-https"]),
    ]
    return {"objects": [*services, *objects], "layers": [layer("Network", *rules)], **extra}


def device_named(document: NirDocument, name: str) -> Device:
    return next(device for device in document.devices if device.name == name)


def first_context(result: ParseResult) -> Context:
    return result.document.devices[0].contexts[0]


def rules_of(result: ParseResult) -> dict[str, SecurityRule]:
    """Règles de la première base du premier équipement, par nom."""
    return {item.name: item for item in first_context(result).rulebases[0].rules}


def names(context: Context, refs: RefList) -> list[str] | str:
    """Noms des éléments d'une colonne."""
    if refs == "any":
        return "any"
    groups = (
        context.zones,
        context.addresses,
        context.address_groups,
        context.services,
        context.service_groups,
        context.applications,
        context.user_groups,
    )
    known = {element.id: element.name for group in groups for element in group}
    return [known[ref] for ref in refs]


def archive(files: dict[str, bytes], mode: str = "w:gz") -> bytes:
    """Archive tar en mémoire."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as target:  # type: ignore[call-overload]
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            target.addfile(info, io.BytesIO(content))
    return buffer.getvalue()
