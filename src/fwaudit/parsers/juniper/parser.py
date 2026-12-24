"""Parseur de configuration Junos (pare-feu SRX) vers le NIR (ADR-0019).

Accepte les trois écritures de ``show configuration`` (``display set``, accolades, XML). Chaque
système logique et chaque tenant devient un contexte NIR du même équipement. Toute instruction non
interprétée est conservée telle quelle.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device, ImportMeta, UnparsedBlock
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.juniper.builder import ContextBuilder, ParseState
from fwaudit.parsers.juniper.lexer import FORMAT_XML, Reading, Statement, read, read_xml
from fwaudit.parsers.juniper.nat import NatReader
from fwaudit.parsers.juniper.objects import ObjectReader, read_schedules
from fwaudit.parsers.juniper.policy import PolicyReader
from fwaudit.parsers.juniper.system import (
    AdminReader,
    read_interfaces,
    read_routes,
    read_zones,
    report_modes,
)
from fwaudit.parsers.juniper.tree import Inheritance, Node, build, inherit, own_statements, take
from fwaudit.vendors.juniper import (
    DEFAULTS_GROUP,
    EXT_DEVICE_NAME,
    EXT_PREFIX,
    PARSER_NAME,
    PARSER_VERSION,
    SINGLE_CONTEXT,
)

DETECT_BYTES: Final = 256 * 1024
DEFAULT_NAME: Final = "junos"
#: Début du message de refus quand le NIR produit serait incohérent (défaut du parseur).
INCOHERENT: Final = "configuration Junos incohérente"
_SECTIONS: Final = (
    rb"(?:security|system|interfaces|applications|groups|logical-systems|tenants|routing-options"
    rb"|schedulers|snmp|chassis|routing-instances)"
)
_SET: Final = re.compile(rb"^(?:set|deactivate) " + _SECTIONS + rb" \S", re.MULTILINE)
_BRACES: Final = re.compile(rb"^(?:inactive: )?" + _SECTIONS + rb" \{\s*$", re.MULTILINE)
_XML: Final = re.compile(rb"<configuration[\s>]")
_XML_SECTIONS: Final = re.compile(rb"<" + _SECTIONS + rb"[\s>]")
_CONTEXT_KINDS: Final = {"logical-systems": "logical-system", "tenants": "tenant"}
#: Mots qui nomment un bloc conservé.
_KIND_WORDS: Final = 2


class JunosParser:
    """Parseur de la configuration Junos d'un SRX."""

    name = PARSER_NAME
    version = PARSER_VERSION
    vendor = Vendor.JUNIPER
    label = "Juniper SRX (show configuration, display set ou display xml)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît les sections de premier niveau d'une configuration Junos."""
        head = data[:DETECT_BYTES]
        if _XML.search(head):
            return _XML_SECTIONS.search(head) is not None
        return _SET.search(head) is not None or _BRACES.search(head) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse la configuration et produit le NIR.

        Raises:
            ValidationError: fichier illisible ou NIR incohérent.
        """
        reading = _read(request)
        state = ParseState(request.filename, request.fingerprint_key)
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        root = build(reading.statements)
        try:
            device = _device(state, root, reading)
            document = NirDocument(meta=meta, devices=(device,))
        except (ValueError, RecursionError) as error:  # jamais de NIR incohérent
            if isinstance(error, ValidationError):
                raise
            msg = f"{INCOHERENT} : {error}"
            raise ValidationError(msg) from None
        _report_reading(state, reading)
        return ParseResult(document, ConversionReport(issues=tuple(state.issues)))


def _read(request: ParseRequest) -> Reading:
    """Instructions du fichier, quelle que soit son écriture."""
    if _XML.search(request.data[:DETECT_BYTES]):
        return read_xml(request.data, request.fingerprint_key)
    try:
        text = request.data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        msg = "configuration Junos illisible : UTF-8 attendu"
        raise ValidationError(msg) from error
    return read(text.replace("\r\n", "\n"), request.fingerprint_key)


def _device(state: ParseState, root: Node, reading: Reading) -> Device:
    """Équipement : l'instance principale, puis chaque système logique et chaque tenant."""
    _report_inheritance(state, inherit(root))
    device_id = make_id("device", "juniper", "junos")
    origin = _Origin(state, device_id, root)
    builders = [_context(origin, root, (), SINGLE_CONTEXT)]
    for word, kind in _CONTEXT_KINDS.items():
        for node in root.get(word).active():
            prefix = (word, node.word)
            builders.append(_context(origin, node, prefix, kind))
    _keep_unread(builders, reading.statements)
    name = root.value("system", "host-name") or DEFAULT_NAME
    builders[0].extensions[EXT_DEVICE_NAME] = name
    contexts = [builder.build() for builder in builders]
    return Device(
        id=device_id,
        name=name,
        vendor=Vendor.JUNIPER,
        os_version=root.value("version"),
        contexts=_named(contexts),
        source_ref=state.source(),
    )


def _named(contexts: list[Context]) -> tuple[Context, ...]:
    """Noms de contextes distincts, même si un tenant porte le nom d'un système logique."""
    seen: Counter[str] = Counter()
    found = []
    for context in contexts:
        seen[context.name] += 1
        number = seen[context.name]
        name = context.name if number == 1 else f"{context.name}_{number}"
        found.append(context.model_copy(update={"name": name}))
    return tuple(found)


@dataclass(frozen=True)
class _Origin:
    """Ce que tous les contextes d'un fichier partagent."""

    state: ParseState
    device_id: str
    root: Node


def _context(origin: _Origin, node: Node, prefix: tuple[str, ...], kind: str) -> ContextBuilder:
    """Contexte NIR d'une instance (``prefix`` vide : instance principale)."""
    state, root = origin.state, origin.root
    name = prefix[1] if prefix else SINGLE_CONTEXT
    ctx = ContextBuilder(
        make_id("context", origin.device_id, "/".join(prefix)), name, kind, state, node
    )
    ctx.prefix = prefix
    if prefix:
        ctx.extensions[EXT_PREFIX] = list(prefix)
    objects = ObjectReader(ctx, root.get("groups", DEFAULTS_GROUP))
    read_interfaces(ctx)
    read_zones(ctx)
    objects.read_addresses()
    objects.read_applications()
    read_schedules(ctx)
    PolicyReader(ctx, objects).read()
    NatReader(ctx, objects).read()
    read_routes(ctx)
    AdminReader(ctx, root.get("system"), main=not prefix).read()
    report_modes(ctx)
    header = [node.get("version"), node.get("system", "host-name")]
    header.extend(book.get("attach") for book in node.get("security", "address-book").active())
    ctx.extensions.update(take(own_statements(header)))
    return ctx


# --- Instructions conservées -------------------------------------------------------------------


def _keep_unread(builders: list[ContextBuilder], statements: Iterable[Statement]) -> None:
    """Un bloc conservé par suite d'instructions de même nature, non lues."""
    owners = {builder.prefix: builder for builder in builders}
    runs: list[tuple[ContextBuilder, str, list[Statement]]] = []
    for statement in statements:
        if statement.used:
            continue
        owner = owners.get(statement.words[:2], builders[0])
        rest = statement.words[len(owner.prefix) :]
        name = " ".join(rest[:_KIND_WORDS])[:200] or "contexte"
        last = runs[-1] if runs else None
        if last and last[0] is owner and last[1] == name and last[2][-1].verb == statement.verb:
            last[2].append(statement)
        else:
            runs.append((owner, name, [statement]))
    counts: Counter[str] = Counter()
    for owner, name, run in runs:
        counts[name] += len(run)
        group = name.startswith("groups ")
        owner.unparsed.append(
            UnparsedBlock(
                id=owner.make("unparsed", str(run[0].rank)),
                name=name,
                text="\n".join(statement.text for statement in run),
                reason="groupe de configuration" if group else f"« {name} » non analysé",
                source_ref=owner.state.source(run),
                vendor_extensions=take(run),
            )
        )
    for name, count in sorted(counts.items()):
        if name.startswith(("groups ", "apply-groups")):
            continue  # voir le point « groups.applied »
        builders[0].state.issue(
            Severity.INFO,
            "unparsed",
            f"{count} instruction(s) « {name} » conservée(s) telle(s) quelle(s), non analysée(s).",
        )


# --- Rapport -----------------------------------------------------------------------------------


def _report_inheritance(state: ParseState, found: Inheritance) -> None:
    if found.applied:
        state.issue(
            Severity.INFO,
            "groups.applied",
            f"Groupes appliqués (apply-groups) : {', '.join(found.applied)}. Les éléments hérités "
            "sont analysés avec les autres.",
        )
    if found.per_node:
        state.issue(
            Severity.WARNING,
            "groups.node",
            "Configuration de grappe : les réglages propres à node0 sont retenus, pas ceux de "
            "node1.",
        )
    if found.missing:
        state.issue(
            Severity.WARNING,
            "groups.missing",
            f"Groupe(s) appliqué(s) mais absent(s) du fichier : {', '.join(found.missing)}. "
            "L'analyse est incomplète.",
        )
    if found.nested:
        state.issue(
            Severity.WARNING,
            "groups.nested",
            f"Groupe(s) qui en appliquent d'autres : {', '.join(found.nested)}. Ce second niveau "
            "n'est pas suivi ; importer plutôt la sortie de « show configuration | display "
            "inheritance ».",
        )


def _report_reading(state: ParseState, reading: Reading) -> None:
    if reading.edits:
        edits = ", ".join(sorted(set(reading.edits)))
        state.issue(
            Severity.BLOCKING,
            "file.script",
            f"Le fichier contient des commandes de modification ({edits}) : "
            "c'est un script, pas un export. Elles ne sont pas exécutées ; importer la sortie de "
            "« show configuration | display set ».",
        )
    if reading.broken:
        lines = ", ".join(map(str, reading.broken[:10]))
        state.issue(
            Severity.WARNING,
            "file.unreadable",
            f"{len(reading.broken)} ligne(s) illisible(s), ignorée(s) (lignes {lines}).",
        )
    if reading.comments:
        state.issue(
            Severity.INFO, "file.comments", f"{reading.comments} annotation(s) non conservée(s)."
        )
    if reading.form == FORMAT_XML:
        state.issue(
            Severity.INFO,
            "file.xml",
            "Import XML : l'export natif est écrit en commandes « set ». Le nom exact des "
            "options non analysées est à vérifier avant tout chargement.",
        )
    if reading.masked:
        state.issue(
            Severity.INFO,
            "secrets.masked",
            f"{reading.masked} secret(s) remplacé(s) par une empreinte non réversible.",
        )
