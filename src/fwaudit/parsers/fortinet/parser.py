"""Parseur FortiOS : sauvegarde texte d'un FortiGate (ou révision FortiManager) vers le NIR.

Étapes (ADR-0016) : lecture CLI bornée, masquage des secrets, découpage en VDOM (un contexte
NIR par VDOM ; ``root`` seul hors mode multi-VDOM), puis pour chaque VDOM : zones, interfaces,
objets, IP virtuelles et pools, routes, politiques ; ensuite l'administration ; enfin tout ce
qui n'a pas été lu devient des blocs conservés tels quels, rattachés à leur VDOM.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NIR_VERSION, NirDocument
from fwaudit.model.policy import AdminAccess, Device, ImportMeta, UnparsedBlock
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.fortinet import network
from fwaudit.parsers.fortinet.admin import AdminReader, build_admin
from fwaudit.parsers.fortinet.builder import ContextBuilder, ParseState
from fwaudit.parsers.fortinet.objects import ObjectReader, ServiceReader, read_schedules
from fwaudit.parsers.fortinet.policy import NatReader, PolicyReader
from fwaudit.parsers.fortinet.secrets import mask_secrets
from fwaudit.vendors import fortinet_cli as cli
from fwaudit.vendors.fortinet import (
    EXT_AFTER_POLICY,
    EXT_CENTRAL,
    EXT_HEADER,
    EXT_HOSTNAME,
    EXT_PATH,
    EXT_POSITION,
    EXT_REPEAT,
    EXT_SERVICES_ONLY,
    EXT_VDOM_MODE,
    PARSER_NAME,
    PARSER_VERSION,
    POLICY_SECTION,
    ROOT_VDOM,
)
from fwaudit.vendors.fortinet_cli import Node

#: Signature de détection, cherchée dans les premiers octets.
_SIGNATURE: Final = re.compile(
    rb"\A(?:#[^\n]{0,400}\n){0,20}?(?:#config-version=|config (?:system global|vdom|global)\s)"
)
_HEAD: Final = 8192
#: Début du message de refus quand le NIR produit serait incohérent (défaut du parseur).
INCOHERENT: Final = "configuration FortiOS incohérente"
DEFAULT_NAME: Final = "FortiGate"
#: Longueur minimale du chemin « vdom <nom> » d'un bloc placé dans un VDOM.
VDOM_PATH_LENGTH: Final = 2
_HEADER_RE: Final = re.compile(r"^#config-version=([A-Za-z0-9]+)-(\d+\.\d+\.\d+)")


@dataclass
class Layout:
    """Découpage du fichier : sections globales et conteneurs de chaque VDOM."""

    global_containers: list[Node]
    vdoms: dict[str, list[Node]] = field(default_factory=dict)
    vdom_mode: bool = False


def read_layout(root: Node) -> Layout:
    """Sections globales et VDOM (``config global`` / ``config vdom`` en mode multi-VDOM)."""
    vdom_blocks = root.configs("vdom")
    if not vdom_blocks and not any(c.name == "global" for c in root.children):
        return Layout([root], {ROOT_VDOM: [root]})
    layout = Layout(root.configs("global"), vdom_mode=True)
    for block in vdom_blocks:
        for entry in block.children:
            if entry.kind == "edit":
                entry.consumed = True
                layout.vdoms.setdefault(entry.name, []).append(entry)
    if not layout.vdoms:
        layout.vdoms[ROOT_VDOM] = []
    return layout


def _peek(containers: list[Node], section: str, key: str) -> str | None:
    """Valeur d'un réglage lue sans marquer la section comme lue."""
    for container in containers:
        for node in container.children:
            setting = node.settings.get(key) if node.name == section else None
            if setting is not None and setting.texts:
                return setting.texts[0]
    return None


class FortiosParser:
    """Parseur FortiOS (sauvegarde texte complète, VDOM compris)."""

    name = PARSER_NAME
    version = PARSER_VERSION
    vendor = Vendor.FORTINET
    label = "Fortinet FortiOS (sauvegarde texte, FortiGate ou révision FortiManager)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît l'en-tête ``#config-version=`` ou un premier bloc ``config`` FortiOS."""
        return _SIGNATURE.match(data[:_HEAD]) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse une sauvegarde FortiOS.

        Raises:
            ValidationError: fichier invalide ou hostile.
        """
        try:
            text = request.data.decode("utf-8")
        except UnicodeDecodeError:
            msg = "sauvegarde FortiOS refusée : encodage UTF-8 attendu"
            raise ValidationError(msg) from None
        root = cli.parse(text)
        masked = mask_secrets(root, request.fingerprint_key)
        state = ParseState(request.filename, request.fingerprint_key)
        layout = read_layout(root)
        device_id = make_id("device", "fortinet", "fortigate")
        contexts = {
            name: ContextBuilder(make_id("context", device_id, name), name, state)
            for name in layout.vdoms
        }
        hostname = _read_device(state, layout, contexts)
        central = _central_management(state, layout)
        _attach_unparsed(state, root, contexts, layout)
        if masked:
            state.issue(
                Severity.INFO,
                "secrets.masked",
                f"{masked} secret(s) remplacé(s) par une empreinte non réversible.",
            )
        meta = ImportMeta(
            file_sha256=hashlib.sha256(request.data).hexdigest(),
            imported_at=request.imported_at,
            parser=self.name,
            parser_version=self.version,
            detected_vendor=self.vendor,
        )
        extensions: dict[str, JsonValue] = {
            EXT_HEADER: list(root.header),
            EXT_VDOM_MODE: layout.vdom_mode,
            EXT_HOSTNAME: hostname is not None,
        }
        if central is not None:
            extensions[EXT_CENTRAL] = central
        try:
            device = _device(device_id, root.header, hostname, contexts, extensions)
            document = NirDocument(nir_version=NIR_VERSION, meta=meta, devices=(device,))
        except ValueError as error:  # filet de sécurité : jamais de NIR incohérent
            msg = f"{INCOHERENT} : {error}"
            raise ValidationError(msg) from None
        return ParseResult(document=document, report=build_report(state.issues))


def _read_device(
    state: ParseState, layout: Layout, contexts: dict[str, ContextBuilder]
) -> str | None:
    """Lit réseau, objets et politique de chaque VDOM, puis l'administration."""
    memberships = {
        name: network.read_zones(contexts[name], containers)
        for name, containers in layout.vdoms.items()
    }
    model = network.read_interfaces(state, layout.global_containers, contexts, memberships)
    for name, containers in layout.vdoms.items():
        ctx = contexts[name]
        objects = ObjectReader(ctx, containers)
        objects.register()
        objects.read_addresses()
        ServiceReader(ctx, containers).read()
        read_schedules(ctx, containers)
        NatReader(ctx, containers).read()
        network.read_routes(ctx, containers)
        PolicyReader(ctx, containers).read()
    management = _peek(layout.global_containers, "system global", "management-vdom")
    if management not in contexts:
        management = next(iter(contexts))
    facts = AdminReader(state, layout.global_containers, layout.vdoms[management]).read()
    for name, ctx in contexts.items():
        services = model.admin_services.get(ctx.context_id, [])
        if name == management:
            ctx.admin_access = build_admin(ctx.context_id, facts, services)
        elif services:
            ctx.admin_access = AdminAccess(
                id=make_id("admin", ctx.context_id, "admin"),
                name="administration",
                services=tuple(services),
                vendor_extensions={EXT_SERVICES_ONLY: True},
            )
    return facts.hostname


def _central_management(state: ParseState, layout: Layout) -> str | None:
    """Type de gestion centrale déclaré (``fortimanager``), signalé au rapport."""
    kind = _peek(layout.global_containers, "system central-management", "type")
    if kind != "fortimanager":
        return None
    state.issue(
        Severity.INFO,
        "central_management",
        "Équipement géré par FortiManager : la configuration analysée est celle de l'équipement "
        "(révision), politique effective comprise (ADR-0016).",
    )
    return kind


def _top_unconsumed(root: Node) -> Iterator[Node]:
    """Blocs non lus dont le parent a été lu (un bloc non lu est conservé en entier)."""
    stack = list(reversed(root.children))
    while stack:
        node = stack.pop()
        if not node.consumed:
            yield node
        else:
            stack.extend(reversed(node.children))


def _occurrences(root: Node) -> dict[int, int]:
    """Rang de chaque section parmi les sections de même chemin (section répétée → 1, 2…).

    Seules comptent les sections qui ont des entrées : une section vide n'est pas réécrite.
    """
    counts: Counter[tuple[str, ...]] = Counter()
    ranks: dict[int, int] = {}
    for node in cli.walk(root):
        if node.kind == "config":
            key = (*cli.path_names(node), node.name)
            ranks[id(node)] = counts[key]
            if any(child.kind == "edit" for child in node.children):
                counts[key] += 1
    return ranks


def _placement(node: Node, occurrences: dict[int, int]) -> dict[str, JsonValue]:
    """Emplacement d'origine d'un bloc conservé, pour le réinsérer à sa place au rendu.

    ``position`` : rang d'une entrée parmi ses sœurs ; ``repeat`` : rang de sa section quand
    une section de même chemin la précède (les entrées sont alors ajoutées à sa suite).
    ``after_policy`` (section entière) : la section suivait une section ``firewall policy`` ;
    sinon elle est réécrite avant les politiques, car FortiOS charge un fichier dans l'ordre et
    un objet doit rester défini avant les politiques qui le citent. La section d'une entrée
    isolée, si elle doit être recréée, l'est avant les politiques.
    """
    placement: dict[str, JsonValue] = {}
    section = node.parent if node.kind == "edit" else node
    parent = section.parent if section is not None else None
    if section is None or parent is None:
        return placement
    if node.kind == "edit":
        repeat = occurrences.get(id(section), 0)
        if repeat:  # placé à la suite de la section précédente de même chemin
            return {EXT_REPEAT: repeat}
        siblings = [c for c in section.children if c.kind == "edit"]
        return {EXT_POSITION: siblings.index(node)}
    preceding = parent.children[: parent.children.index(section)]
    if any(c.kind == "config" and c.name == POLICY_SECTION for c in preceding):
        placement[EXT_AFTER_POLICY] = True
    return placement


def _attach_unparsed(
    state: ParseState, root: Node, contexts: dict[str, ContextBuilder], layout: Layout
) -> None:
    """Crée un bloc conservé par élément non lu, rattaché au VDOM de son chemin."""
    first = next(iter(contexts.values()))
    occurrences = _occurrences(root)
    seen: Counter[str] = Counter()
    kinds: Counter[str] = Counter()
    for node in _top_unconsumed(root):
        names = cli.path_names(node)
        ctx = first
        if layout.vdom_mode and len(names) >= VDOM_PATH_LENGTH and names[0] == "vdom":
            ctx = contexts.get(names[1], first)
        text = cli.dump(node)
        path: list[JsonValue] = list(names)
        key = json.dumps(path) + "\x1f" + hashlib.sha256(text.encode()).hexdigest()
        seen[key] += 1
        extensions: dict[str, JsonValue] = {EXT_PATH: path, **_placement(node, occurrences)}
        ctx.unparsed.append(
            UnparsedBlock(
                id=make_id("unparsed", ctx.context_id, f"{key}\x1f{seen[key]}"),
                name=node.name or node.kind,
                text=text,
                reason=f"bloc « {node.name[:80]} » non pris en charge par le parseur FortiOS",
                source_ref=state.source(node),
                vendor_extensions=extensions,
            )
        )
        kinds[" / ".join([*names, node.name]) if node.kind == "config" else " / ".join(names)] += 1
    for kind, count in sorted(kinds.items()):
        state.issue(
            Severity.INFO,
            "unparsed",
            f"{count} bloc(s) « {kind} » conservé(s) tel(s) quel(s), non analysé(s).",
        )


def build_report(issues: list[ConversionIssue]) -> ConversionReport:
    """Rapport sans doublons."""
    return ConversionReport(issues=tuple(dict.fromkeys(issues)))


def _device(
    device_id: str,
    header: list[str],
    hostname: str | None,
    contexts: dict[str, ContextBuilder],
    extensions: dict[str, JsonValue],
) -> Device:
    """Équipement NIR validé (modèle et version d'après l'en-tête ``#config-version=``)."""
    match = next((m for line in header if (m := _HEADER_RE.match(line))), None)
    return Device(
        id=device_id,
        name=hostname or DEFAULT_NAME,
        vendor=Vendor.FORTINET,
        model=match.group(1) if match else None,
        os_version=match.group(2) if match else None,
        vendor_extensions=extensions,
        contexts=tuple(ctx.build() for ctx in contexts.values()),
    )
