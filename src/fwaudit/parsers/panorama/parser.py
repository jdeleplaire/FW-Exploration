"""Parseur Panorama : export de configuration vers une politique effective par pare-feu géré.

Le document NIR produit contient Panorama lui-même (son administration et les
blocs non analysés de niveau Panorama), puis un équipement par pare-feu membre d'un device group,
avec un contexte par vsys.
"""

from __future__ import annotations

import hashlib

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NIR_VERSION, NirDocument
from fwaudit.model.policy import Device, ImportMeta
from fwaudit.model.report import Severity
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
    report_rejected,
)
from fwaudit.parsers.paloalto.secrets import mask_secrets
from fwaudit.parsers.paloalto.system import parse_system
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.parsers.panorama.firewall import FirewallBuilder
from fwaudit.parsers.panorama.layout import Layout, mark_used, memberships, read_layout
from fwaudit.parsers.panorama.policy import RuleTracker
from fwaudit.vendors.paloalto import (
    EXT_CONFIG_ATTRIBUTES,
    EXT_DEVICE_GROUP,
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
        root = xml.parse_bytes(request.data, max_elements=request.max_elements)
        if root.tag != "config":
            msg = "racine <config> attendue pour un export Panorama"
            raise ValidationError(msg)
        xml.strip_whitespace(root)
        masked = mask_secrets(root, request.fingerprint_key)
        state = ParseState(Walker(root), request.filename, request.fingerprint_key, managed=True)
        load_metadata(state, root)
        panorama = next(iter(state.walker.entries(root, "devices")), None)
        if panorama is None:
            msg = "export Panorama sans section devices/entry"
            raise ValidationError(msg)
        console = _console(state, root, panorama)
        firewalls = _firewalls(state, read_layout(state, root, panorama))
        report_rejected(state)
        attach_unparsed(state, lambda _steps: console.contexts[0])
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
        try:
            devices = (_device(root, console), *(_device(root, *item) for item in firewalls))
            document = NirDocument(nir_version=NIR_VERSION, meta=meta, devices=devices)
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


def _firewalls(state: ParseState, layout: Layout) -> list[tuple[DeviceDraft, dict[str, JsonValue]]]:
    """Pare-feu gérés, avec les extensions qui décrivent leur rattachement."""
    tracker = RuleTracker()
    builder = FirewallBuilder(state, layout, tracker)
    used: set[str] = set()
    result: list[tuple[DeviceDraft, dict[str, JsonValue]]] = []
    members = memberships(state, layout)
    for serial, assignments in members.items():
        draft, stack = builder.build(serial, assignments)
        extensions: dict[str, JsonValue] = {
            EXT_ROLE: ROLE_MANAGED,
            EXT_SERIAL: serial,
            EXT_DEVICE_GROUP: [*sorted(set(assignments.values()))],
        }
        if stack is not None:
            used.add(stack)
            extensions[EXT_TEMPLATE_STACK] = stack
        result.append((draft, extensions))
    tracker.release_unapplied(state)
    mark_used(state, layout, used)
    for group in layout.groups:
        if group not in builder.groups_used:
            state.issue(
                Severity.INFO,
                "panorama.empty-group",
                f"Device group « {group} » sans pare-feu géré dans l'export : non audité, "
                "conservé tel quel.",
            )
    return result


def _device(
    root: Element, draft: DeviceDraft, extensions: dict[str, JsonValue] | None = None
) -> Device:
    """Équipement NIR validé (Panorama si ``extensions`` est absent)."""
    attributes: dict[str, JsonValue] = {str(k): str(v) for k, v in root.attrib.items()}
    base: dict[str, JsonValue] = extensions or {EXT_ROLE: ROLE_PANORAMA}
    default_name = draft.entry if extensions else DEFAULT_PANORAMA_NAME
    return Device(
        id=draft.device_id,
        name=draft.hostname or default_name,
        vendor=Vendor.PALOALTO,
        os_version=None if extensions else root.get("version"),  # version des pare-feu inconnue
        vendor_extensions={**base, EXT_CONFIG_ATTRIBUTES: attributes},
        contexts=tuple(ctx.build() for ctx in draft.contexts),
    )
