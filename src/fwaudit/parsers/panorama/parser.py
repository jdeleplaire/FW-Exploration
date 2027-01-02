"""Parseur Panorama : export de configuration vers une politique effective par pare-feu géré.

Le document NIR produit contient Panorama lui-même (son administration et les
blocs non analysés de niveau Panorama), puis un équipement par pare-feu membre d'un device group,
avec un contexte par vsys.
"""

from __future__ import annotations

import hashlib

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NIR_VERSION, NirDocument
from fwaudit.model.policy import Device, ImportMeta
from fwaudit.model.report import ConversionReport, Severity
from fwaudit.model.scope import ConfigScope
from fwaudit.parsers.archive import Selection
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto.admin import parse_admin
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.parser import (
    INCOHERENT,
    PANORAMA_MARKERS,
    DeviceDraft,
    attach_unparsed,
    build_report,
    is_panos_config,
    load_metadata,
    report_masked,
    report_rejected,
)
from fwaudit.parsers.paloalto.secrets import mask_secrets
from fwaudit.parsers.paloalto.system import parse_system
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.parsers.panorama.bundle import FirewallFiles, selection_issues
from fwaudit.parsers.panorama.firewall import FirewallBuilder
from fwaudit.parsers.panorama.layout import Layout, attached, mark_used, memberships, read_layout
from fwaudit.parsers.panorama.local import LocalConfig, read_root
from fwaudit.parsers.panorama.policy import RuleTracker
from fwaudit.parsers.panorama.scopes import build_scopes
from fwaudit.vendors.paloalto import (
    EXT_CONFIG_ATTRIBUTES,
    EXT_DEVICE_GROUP,
    EXT_LOCAL_CONFIG,
    EXT_ROLE,
    EXT_SERIAL,
    EXT_TEMPLATE_STACK,
    PANORAMA_PARSER_NAME,
    PANORAMA_PARSER_VERSION,
    ROLE_MANAGED,
    ROLE_PANORAMA,
)

#: Nom de l'équipement Panorama quand l'export ne déclare pas de nom d'hôte.
DEFAULT_PANORAMA_NAME = "panorama"


class PanoramaParser:
    """Parseur des exports Panorama (device groups, templates, piles de templates)."""

    name = PANORAMA_PARSER_NAME
    version = PANORAMA_PARSER_VERSION
    vendor = Vendor.PALOALTO
    label = "Palo Alto Panorama (export de configuration)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît une configuration PAN-OS portant des éléments propres à Panorama."""
        return is_panos_config(data) and PANORAMA_MARKERS.search(data) is not None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse un export Panorama.

        Raises:
            ValidationError: document invalide, hostile ou sans section ``devices/entry``.
        """
        digest = hashlib.sha256(request.data).hexdigest()
        return build(request, request.data, request.filename, FirewallFiles(request, {}), digest)


def parse_bundle(request: ParseRequest, selection: Selection, console: str) -> ParseResult:
    """Analyse une archive « Panorama and devices config bundle ».

    Args:
        request: demande d'analyse de l'archive.
        selection: configurations PAN-OS de l'archive.
        console: chemin de celle de Panorama.

    Raises:
        ValidationError: configuration de Panorama invalide ou hostile.
    """
    data = selection.files.pop(console)
    issues = tuple(selection_issues(selection, console))
    digest = hashlib.sha256(request.data).hexdigest()
    files = FirewallFiles(request, selection.files)
    result = build(request, data, f"{request.filename}!{console}"[:1024], files, digest)
    report = ConversionReport(issues=(*result.report.issues, *issues))
    return ParseResult(document=result.document, report=report)


def build(
    request: ParseRequest, data: bytes, filename: str, files: FirewallFiles, digest: str
) -> ParseResult:
    """Document d'un export Panorama, complété par les fichiers de ses pare-feu.

    Args:
        request: demande d'analyse.
        data: configuration de Panorama.
        filename: son nom.
        files: configurations des pare-feu, s'il y en a.
        digest: empreinte du fichier importé.

    Raises:
        ValidationError: document invalide, hostile ou sans section ``devices/entry``.
    """
    root = read_root(data, request.max_elements)
    masked = mask_secrets(root, request.fingerprint_key)
    state = ParseState(Walker(root), filename, request.fingerprint_key, managed=True)
    load_metadata(state, root)
    panorama = next(iter(state.walker.entries(root, "devices")), None)
    if panorama is None:
        msg = "export Panorama sans section devices/entry"
        raise ValidationError(msg)
    console = _console(state, root, panorama)
    layout = read_layout(state, root, panorama)
    try:
        firewalls, scopes = _firewalls(state, layout, files)
        others = tuple(files.others(state))
        report_rejected(state)
        attach_unparsed(state, lambda _steps: console.contexts[0])
        report_masked(state, masked + files.masked)
        meta = ImportMeta(
            file_sha256=digest,
            imported_at=request.imported_at,
            parser=PANORAMA_PARSER_NAME,
            parser_version=PANORAMA_PARSER_VERSION,
            detected_vendor=Vendor.PALOALTO,
        )
        devices = (_device(root, console), *firewalls, *others)
        document = NirDocument(nir_version=NIR_VERSION, meta=meta, devices=devices, scopes=scopes)
    except ValueError as error:  # filet de sécurité : jamais de NIR incohérent
        msg = f"{INCOHERENT} : {error}"
        raise ValidationError(msg) from None
    return ParseResult(document=document, report=build_report(state.issues))


def _console(state: ParseState, root: Element, panorama: Element) -> DeviceDraft:
    """Panorama lui-même : un contexte portant son administration."""
    draft = DeviceDraft(
        entry=panorama.get("name", ""),
        device_id=make_id("device", "paloalto-panorama", ROLE_PANORAMA),
    )
    ctx = ContextBuilder(
        make_id("context", draft.device_id, ROLE_PANORAMA),
        ROLE_PANORAMA,
        state,
        draft.device_id,
        kind=ROLE_PANORAMA,
    )
    ctx.admin_access, draft.hostname = parse_admin(state, root, panorama, ctx.context_id, ())
    parse_system(state, ctx, panorama)
    draft.contexts.append(ctx)
    return draft


def _firewalls(
    state: ParseState, layout: Layout, files: FirewallFiles
) -> tuple[list[Device], tuple[ConfigScope, ...]]:
    """Pare-feu gérés et arborescence des niveaux de configuration."""
    tracker = RuleTracker()
    builder = FirewallBuilder(state, layout, tracker)
    used: set[str] = set()
    devices: list[Device] = []
    members = memberships(state, layout)
    serials = list(dict.fromkeys((*members, *attached(layout))))
    if files.files:
        files.assign(state, layout, serials)
    for serial in serials:
        local = files.take(state, serial)
        if serial not in members and local is None:
            state.issue(
                Severity.INFO,
                "panorama.unassigned",
                f"Pare-feu « {serial} » : dans une pile de templates mais aucun device group, et "
                "configuration non fournie : non audité.",
            )
            continue
        assignments = members.get(serial, {})
        draft, stack = builder.build(serial, assignments, local)
        extensions: dict[str, JsonValue] = {
            EXT_ROLE: ROLE_MANAGED,
            EXT_SERIAL: serial,
            EXT_DEVICE_GROUP: [*sorted(set(assignments.values()))],
        }
        if stack is not None:
            used.add(stack)
            extensions[EXT_TEMPLATE_STACK] = stack
        if local is not None:
            extensions[EXT_LOCAL_CONFIG] = True
        devices.append(_device(state.walker.root, draft, extensions, local))
    tracker.release_unapplied(state)
    mark_used(state, layout, used)
    groups_used = {name for placement in builder.placements for name in placement.groups}
    for group in layout.groups:
        if group not in groups_used:
            state.issue(
                Severity.INFO,
                "panorama.empty-group",
                f"Device group « {group} » sans pare-feu géré dans l'export : non audité, "
                "conservé tel quel.",
            )
    return devices, build_scopes(state, layout, builder.placements)


def _device(
    root: Element,
    draft: DeviceDraft,
    extensions: dict[str, JsonValue] | None = None,
    local: LocalConfig | None = None,
) -> Device:
    """Équipement NIR validé (Panorama si ``extensions`` est absent)."""
    attributes: dict[str, JsonValue] = {str(k): str(v) for k, v in root.attrib.items()}
    base: dict[str, JsonValue] = extensions or {EXT_ROLE: ROLE_PANORAMA}
    default_name = draft.entry if extensions else DEFAULT_PANORAMA_NAME
    version = local.version if local is not None else None  # sinon inconnue pour un pare-feu
    return Device(
        id=draft.device_id,
        name=draft.hostname or default_name,
        vendor=Vendor.PALOALTO,
        os_version=version if extensions else root.get("version"),
        vendor_extensions={**base, EXT_CONFIG_ATTRIBUTES: attributes},
        contexts=tuple(ctx.build() for ctx in draft.contexts),
    )
