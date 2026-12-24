"""Parseur ``show running-config`` d'un ASA ou d'un FTD vers le NIR (ADR-0018).

Un fichier porte une configuration, ou plusieurs mises bout à bout (une par contexte de sécurité) :
chacune devient un contexte NIR du même équipement. Toute commande non interprétée est conservée
telle quelle, à sa place.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Final

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device, ImportMeta, UnparsedBlock
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.cisco.acl import PolicyReader
from fwaudit.parsers.cisco.blocks import VERSION_RE, Block, Segment, read_segments
from fwaudit.parsers.cisco.builder import ContextBuilder, ParseState, source_ext
from fwaudit.parsers.cisco.nat import NatReader
from fwaudit.parsers.cisco.objects import ObjectReader, read_schedules
from fwaudit.parsers.cisco.system import (
    AdminReader,
    effective_log_level,
    read_interfaces,
    read_routes,
    report_implicit_permits,
)
from fwaudit.vendors.cisco import (
    EXT_HOSTNAME,
    EXT_PLATFORM,
    EXT_SOURCE,
    EXT_VERSION,
    PARSER_NAME,
    PARSER_VERSION,
    PLATFORM_ASA,
    PLATFORM_FTD,
    SINGLE_CONTEXT,
)

_DETECT: Final = re.compile(
    rb"^(?:(?:ASA|NGFW) Version \d|access-list \S+ (?:extended|advanced) (?:permit|deny|trust) "
    rb"|access-group \S+ (?:global|in interface |out interface )| security-level \d)",
    re.MULTILINE,
)
DETECT_BYTES: Final = 256 * 1024
DEFAULT_NAME: Final = "ciscoasa"
#: Début du message de refus quand le NIR produit serait incohérent (défaut du parseur).
INCOHERENT: Final = "configuration Cisco incohérente"
#: NAT antérieur à ASA 8.3.
_LEGACY_NAT: Final = ("global (", "static (")


class AsaParser:
    """Parseur de la configuration texte ASA et FTD."""

    name = PARSER_NAME
    version = PARSER_VERSION
    vendor = Vendor.CISCO
    label = "Cisco ASA ou FTD (show running-config)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît la ligne de version ou des commandes propres à l'ASA."""
        return _DETECT.search(data[:DETECT_BYTES]) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse la configuration et produit le NIR.

        Raises:
            ValidationError: texte illisible ou NIR incohérent.
        """
        try:
            text = request.data.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            msg = "configuration Cisco illisible : UTF-8 attendu"
            raise ValidationError(msg) from error
        state = ParseState(request.filename, request.fingerprint_key)
        segments = read_segments(text, request.fingerprint_key)
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        try:
            document = NirDocument(meta=meta, devices=(_device(state, segments),))
        except ValueError as error:  # filet de sécurité : jamais de NIR incohérent
            msg = f"{INCOHERENT} : {error}"
            raise ValidationError(msg) from None
        masked = sum(segment.masked for segment in segments)
        if masked:
            state.issue(
                Severity.INFO,
                "secrets.masked",
                f"{masked} secret(s) remplacé(s) par une empreinte non réversible.",
            )
        return ParseResult(document, ConversionReport(issues=tuple(state.issues)))


def _device(state: ParseState, segments: list[Segment]) -> Device:
    """Équipement : un contexte par configuration du fichier."""
    device_id = make_id("device", "cisco", "asa")
    seen: Counter[str] = Counter()
    contexts: list[Context] = []
    hostnames = [_hostname(segment.blocks) for segment in segments]
    for segment, hostname in zip(segments, hostnames, strict=True):
        name = SINGLE_CONTEXT if len(segments) == 1 else hostname or DEFAULT_NAME
        seen[name] += 1
        if seen[name] > 1:
            name = f"{name}_{seen[name]}"  # reste un nom d'hôte valide
        contexts.append(_context(state, device_id, name, segment))
    version = next((m for s in segments if (m := VERSION_RE.match(s.version or ""))), None)
    platform = PLATFORM_FTD if version and version[1] == "NGFW" else PLATFORM_ASA
    return Device(
        id=device_id,
        name=next(filter(None, hostnames), DEFAULT_NAME),
        vendor=Vendor.CISCO,
        model=next((s.hardware for s in segments if s.hardware), None),
        os_version=version[2] if version else None,
        contexts=tuple(contexts),
        source_ref=state.source(),
        vendor_extensions={EXT_PLATFORM: platform},
    )


def _hostname(blocks: list[Block]) -> str | None:
    words = next((b.words for b in blocks if b.words[0] == "hostname"), [])
    return words[1] if len(words) > 1 else None


def _context(state: ParseState, device_id: str, name: str, segment: Segment) -> Context:
    """Contexte NIR d'une configuration."""
    blocks = segment.blocks
    context_id = make_id("context", device_id, name)
    kind = "context" if name != SINGLE_CONTEXT else "default"
    if "<system>" in (segment.version or ""):
        kind = "system"
    ctx = ContextBuilder(context_id, name, kind, state)
    objects = ObjectReader(ctx, blocks)
    read_interfaces(ctx, objects, blocks)
    objects.read_all()
    schedules = read_schedules(ctx, blocks)
    facts = AdminReader(ctx, objects).read(blocks)
    PolicyReader(ctx, objects, schedules, effective_log_level(facts)).read(blocks)
    NatReader(ctx, objects).read(blocks)
    read_routes(ctx, objects, blocks)
    report_implicit_permits(ctx, blocks)
    _header(ctx, segment)
    _keep_unread(ctx, blocks)
    return ctx.build()


def _header(ctx: ContextBuilder, segment: Segment) -> None:
    """Nom d'hôte, version et alias : portés par le contexte, réécrits tels quels."""
    aliases = [b for b in segment.blocks if b.words[0] in {"names", "name"} and not b.used]
    ctx.extensions.update(source_ext(aliases))
    hosts = [b for b in segment.blocks if b.words[0] == "hostname" and len(b.words) > 1]
    if hosts:
        hosts[0].used = True
        ctx.extensions[EXT_HOSTNAME] = hosts[0].rank
    if segment.version:
        ctx.extensions[EXT_VERSION] = segment.version
    if not ctx.extensions[EXT_SOURCE]:
        del ctx.extensions[EXT_SOURCE]


def _keep_unread(ctx: ContextBuilder, blocks: list[Block]) -> None:
    """Un bloc conservé par suite de commandes de même nature, non lues."""
    runs: list[list[Block]] = []
    for block in blocks:
        if block.used:
            continue
        previous = runs[-1][-1] if runs else None
        if previous and previous.rank == block.rank - 1 and _kind(previous) == _kind(block):
            runs[-1].append(block)
        else:
            runs.append([block])
    kinds: Counter[str] = Counter()
    for run in runs:
        name = _kind(run[0])
        kinds[name] += len(run)
        extensions: dict[str, JsonValue] = source_ext(run)
        ctx.unparsed.append(
            UnparsedBlock(
                id=ctx.make("unparsed", str(run[0].rank)),
                name=name,
                text="\n".join(block.text for block in run),
                reason=f"commande « {name[:80]} » non analysée",
                source_ref=ctx.state.source(run),
                vendor_extensions=extensions,
            )
        )
    if any(b.head.startswith(_LEGACY_NAT) for b in blocks if b.words[0] in {"global", "static"}):
        ctx.state.issue(
            Severity.BLOCKING,
            "nat.legacy",
            "NAT antérieur à ASA 8.3 (« static », « global ») : non analysé, et les règles y sont "
            "écrites avec les adresses traduites. Version non prise en charge.",
        )
    for name, count in sorted(kinds.items()):
        ctx.state.issue(
            Severity.INFO,
            "unparsed",
            f"{count} commande(s) « {name} » conservée(s) telle(s) quelle(s), non analysée(s).",
        )


def _kind(block: Block) -> str:
    """Nature d'une commande : premier mot, et nom pour une access-list."""
    words = block.words
    return " ".join(words[:2]) if words[0] == "access-list" else words[0]
