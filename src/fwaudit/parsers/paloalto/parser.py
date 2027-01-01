"""Parseur PAN-OS : ``running-config.xml`` d'un pare-feu autonome vers le NIR.

Étapes : lecture XML durcie, retrait des blancs, masquage des secrets, puis pour chaque
équipement (``devices/entry``) et chaque vsys : objets partagés et locaux, zones, règles de
sécurité et NAT ; ensuite interfaces, routes et administration, répartis entre les vsys ; enfin,
tout ce qui n'a pas été compris devient des blocs conservés tels quels.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model.base import Vendor, make_id
from fwaudit.model.document import NIR_VERSION, NirDocument
from fwaudit.model.policy import AdminAccess, Device, ImportMeta, UnparsedBlock
from fwaudit.model.report import ConversionIssue, ConversionReport, Severity
from fwaudit.parsers.base import ParseRequest, ParseResult
from fwaudit.parsers.paloalto import network
from fwaudit.parsers.paloalto.admin import parse_admin
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.objects import add_predefined_services, parse_objects
from fwaudit.parsers.paloalto.policy import parse_nat, parse_security
from fwaudit.parsers.paloalto.secrets import mask_secrets
from fwaudit.parsers.paloalto.walker import PathStep, Walker, fragment, path_steps
from fwaudit.vendors.paloalto import (
    EXT_CONFIG_ATTRIBUTES,
    EXT_DEVICE_ENTRY,
    EXT_HOSTNAME,
    EXT_IMPLICIT,
    EXT_IMPORT,
    EXT_PATH,
    EXT_POSITION,
    EXT_SERVICES_ONLY,
    PARSER_NAME,
    PARSER_VERSION,
)

#: Signature de détection, cherchée dans les premiers octets (motif borné, sans retour arrière).
_SIGNATURE: Final = re.compile(rb'<config\s[^>]{0,200}version="\d')
#: Sections de premier niveau dont l'une au moins doit figurer dans une configuration PAN-OS.
_SECTIONS: Final = (b"<devices>", b"<shared>", b"<mgt-config>")
#: Éléments propres à Panorama : un tel export relève du parseur Panorama.
PANORAMA_MARKERS: Final = re.compile(rb"<(?:device-group|template|template-stack)>")
_HEAD: Final = 4096
#: Début du message de refus quand le NIR produit serait incohérent (défaut du parseur).
INCOHERENT: Final = "configuration PAN-OS incohérente"
#: Rang, dans un chemin structuré, de devices/entry et de vsys/entry.
_DEVICE_DEPTH: Final = 2
_VSYS_DEPTH: Final = 4


@dataclass
class DeviceDraft:
    """Équipement en cours d'analyse.

    Attributes:
        entry: nom de ``devices/entry``.
        device_id: identifiant NIR.
        contexts: contextes (un par vsys), le premier recevant les éléments globaux.
    """

    entry: str
    device_id: str
    contexts: list[ContextBuilder] = field(default_factory=list)
    hostname: str | None = None


def is_panos_config(data: bytes) -> bool:
    """Vrai si ``data`` commence comme une configuration PAN-OS (pare-feu ou Panorama)."""
    return _SIGNATURE.search(data[:_HEAD]) is not None and any(s in data for s in _SECTIONS)


class PanosParser:
    """Parseur PAN-OS (``running-config.xml``, pare-feu autonome, multi-vsys)."""

    name = PARSER_NAME
    version = PARSER_VERSION
    vendor = Vendor.PALOALTO
    label = "Palo Alto PAN-OS (running-config.xml)"

    def detect(self, data: bytes) -> bool:
        """Reconnaît une racine ``<config version="…">`` d'un pare-feu (pas d'un Panorama)."""
        return is_panos_config(data) and PANORAMA_MARKERS.search(data) is None

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse une configuration PAN-OS.

        Raises:
            ValidationError: document invalide, hostile ou sans équipement.
        """
        root = xml.parse_bytes(request.data, max_elements=request.max_elements)
        if root.tag != "config":
            msg = "racine <config> attendue pour une configuration PAN-OS"
            raise ValidationError(msg)
        xml.strip_whitespace(root)
        masked = mask_secrets(root, request.fingerprint_key)
        state = ParseState(Walker(root), request.filename, request.fingerprint_key)
        drafts = [_device(state, root, entry) for entry in state.walker.entries(root, "devices")]
        if not drafts:
            msg = "configuration PAN-OS sans équipement (devices/entry)"
            raise ValidationError(msg)
        report_rejected(state)
        attach_unparsed(state, lambda steps: _target(drafts, steps))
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
            devices = tuple(_build_device(root, draft) for draft in drafts)
            document = NirDocument(nir_version=NIR_VERSION, meta=meta, devices=devices)
        except ValueError as error:  # filet de sécurité : jamais de NIR incohérent
            msg = f"{INCOHERENT} : {error}"
            raise ValidationError(msg) from None
        return ParseResult(document=document, report=build_report(state.issues))


def report_rejected(state: ParseState) -> None:
    """Signale les entrées sans nom ou en double, conservées sans analyse."""
    for element in state.walker.rejected:
        name = element.get("name")
        state.issue(
            Severity.WARNING,
            "entry.rejected",
            f"Entrée « {name} » en double, conservée sans analyse."
            if name
            else "Entrée sans nom, conservée sans analyse.",
        )


def build_report(issues: list[ConversionIssue]) -> ConversionReport:
    """Rapport sans doublons (les objets partagés sont lus une fois par vsys)."""
    unique = list(dict.fromkeys(issues))
    return ConversionReport(issues=tuple(unique))


def _device(state: ParseState, root: Element, entry: Element) -> DeviceDraft:
    """Analyse un équipement : vsys, puis réseau et administration répartis entre eux."""
    walker = state.walker
    name = entry.get("name", "")
    draft = DeviceDraft(entry=name, device_id=make_id("device", "paloalto", name))
    shared = walker.child(root, "shared")
    memberships: list[dict[str, str]] = []
    imports: list[list[str]] = []
    vsys_entries: list[Element | None] = [*walker.entries(entry, "vsys")] or [None]
    for vsys in vsys_entries:
        ctx, membership, imported = _vsys(state, draft, shared, vsys)
        draft.contexts.append(ctx)
        memberships.append(membership)
        imports.append(imported)
    model = network.NetworkModel()
    network.parse_interfaces(state, entry, model)
    network.parse_routes(state, entry, model, draft.device_id)
    assign_network(state, draft, model, memberships, imports)
    assign_admin(state, root, entry, draft, network.read_management_profiles(entry))
    return draft


def _vsys(
    state: ParseState, draft: DeviceDraft, shared: Element | None, vsys: Element | None
) -> tuple[ContextBuilder, dict[str, str], list[str]]:
    """Un vsys : objets, zones et politique ; retourne aussi zones et interfaces importées."""
    walker = state.walker
    name = vsys.get("name", "vsys1") if vsys is not None else "vsys1"
    ctx = ContextBuilder(make_id("context", draft.device_id, name), name, state, draft.device_id)
    add_predefined_services(ctx)
    if shared is not None:
        parse_objects(state, ctx, shared, shared=True)
    if vsys is None:
        ctx.extensions[EXT_IMPLICIT] = True
        parse_security(state, ctx, xml.new_element("vsys"))
        return ctx, {}, []
    parse_objects(state, ctx, vsys, shared=False)
    membership = network.parse_zones(state, ctx, vsys)
    parse_security(state, ctx, vsys)
    parse_nat(state, ctx, vsys)
    imported_node = walker.path(vsys, "import", "network")
    imported = walker.members(imported_node, "interface") if imported_node is not None else None
    if imported is not None:
        ctx.extensions[EXT_IMPORT] = True
    return ctx, membership, imported or []


def assign_network(
    state: ParseState,
    draft: DeviceDraft,
    model: network.NetworkModel,
    memberships: list[dict[str, str]],
    imports: list[list[str]],
) -> None:
    """Répartit interfaces et routes : vsys de la zone, sinon vsys d'import, sinon le premier.

    Les identifiants d'interface sont propres au contexte : une interface citée par un vsys qui
    ne la possède pas (zone, route) y devient une interface implicite, marquée et non rendue.
    """
    owner: dict[str, int] = {}
    for index, membership in enumerate(memberships):  # la zone l'emporte sur l'import
        for name in membership:
            owner.setdefault(name, index)
    for index, imported in enumerate(imports):
        for name in imported:
            owner.setdefault(name, index)
    for name, interface_draft in model.interfaces.items():
        ctx = draft.contexts[owner.get(name, 0)]
        zone_id = memberships[owner.get(name, 0)].get(name)
        ctx.interfaces.append(
            network.build_interface(interface_draft, state, ctx.context_id, zone_id)
        )
    for index, membership in enumerate(memberships):
        for name, zone_id in membership.items():
            _ensure_interface(draft.contexts[index], name, zone_id)
    for route, interface in model.routes:
        ctx = draft.contexts[owner.get(interface or "", 0)]
        if interface:
            _ensure_interface(ctx, interface, None)
            interface_id = make_id("interface", ctx.context_id, interface)
            ctx.routes.append(route.model_copy(update={"interface_id": interface_id}))
        else:
            ctx.routes.append(route)


def _ensure_interface(ctx: ContextBuilder, name: str, zone_id: str | None) -> None:
    """Ajoute une interface implicite si ``name`` n'existe pas encore dans le contexte."""
    if all(interface.name != name for interface in ctx.interfaces):
        ctx.interfaces.append(network.implicit_interface(name, ctx.context_id, zone_id))


def assign_admin(
    state: ParseState,
    root: Element,
    entry: Element,
    draft: DeviceDraft,
    profiles: dict[str, tuple[str, ...]],
) -> None:
    """Administration complète dans le premier vsys ; services seuls dans les autres."""
    first, *others = draft.contexts
    services = network.admin_services(first.interfaces, profiles)
    first.admin_access, draft.hostname = parse_admin(state, root, entry, first.context_id, services)
    for ctx in others:
        services = network.admin_services(ctx.interfaces, profiles)
        if services:
            ctx.admin_access = AdminAccess(
                id=make_id("admin", ctx.context_id, "admin"),
                name="administration",
                services=services,
                vendor_extensions={EXT_SERVICES_ONLY: True},
            )


def _target(drafts: list[DeviceDraft], steps: tuple[tuple[str, str | None], ...]) -> ContextBuilder:
    """Contexte qui reçoit un bloc non analysé, d'après son chemin."""
    draft = drafts[0]
    if len(steps) > _DEVICE_DEPTH and steps[1] == ("devices", None):
        draft = next((d for d in drafts if d.entry == steps[_DEVICE_DEPTH][1]), drafts[0])
    if len(steps) > _VSYS_DEPTH and steps[_VSYS_DEPTH - 1] == ("vsys", None):
        name = steps[_VSYS_DEPTH][1]
        return next((c for c in draft.contexts if c.name == name), draft.contexts[0])
    return draft.contexts[0]


def attach_unparsed(
    state: ParseState, target: Callable[[tuple[PathStep, ...]], ContextBuilder]
) -> None:
    """Crée un bloc conservé pour chaque élément non compris, avec un résumé au rapport.

    Args:
        state: état d'analyse (son parcours fournit les éléments non compris).
        target: contexte qui reçoit un bloc, d'après le chemin de son parent dans le fichier.
    """
    seen: Counter[str] = Counter()
    kinds: Counter[str] = Counter()
    for parent, child in state.walker.leftovers():
        steps = path_steps(state.origin(parent))
        text = fragment(child)
        path: list[JsonValue] = [[tag, name] for tag, name in steps]
        key = json.dumps(path) + "\x1f" + hashlib.sha256(text.encode()).hexdigest()
        seen[key] += 1
        ctx = target(steps)
        ctx.unparsed.append(
            UnparsedBlock(
                id=make_id("unparsed", ctx.context_id, f"{key}\x1f{seen[key]}"),
                name=str(child.tag),
                text=text,
                reason=f"élément « {child.tag!s} » non pris en charge par le parseur PAN-OS",
                source_ref=state.source(child),
                vendor_extensions=_block_extensions(path, child),
            )
        )
        kinds["/".join(tag for tag, _ in steps[1:]) + "/" + str(child.tag)] += 1
    for kind, count in sorted(kinds.items()):
        state.issue(
            Severity.INFO,
            "unparsed",
            f"{count} bloc(s) « {kind} » conservé(s) tel(s) quel(s), non analysé(s).",
        )


def _block_extensions(path: list[JsonValue], child: Element) -> dict[str, JsonValue]:
    """Extensions d'un bloc conservé : chemin, et pour une entrée, son rang parmi ses sœurs.

    La position compte dans une base de règles : une règle non analysable doit être réécrite à
    sa place, pas en fin de base. Le renderer réinsère les blocs dans l'ordre du document, chacun
    à son rang, ce qui reconstitue exactement l'ordre d'origine.
    """
    extensions: dict[str, JsonValue] = {EXT_PATH: path}
    if child.tag != "entry":
        return extensions
    preceding = list(child.itersiblings("entry", preceding=True))
    name = child.get("name")
    if name and any(node.get("name") == name for node in preceding):
        return extensions  # doublon : toujours réécrit après l'original, qui reste prioritaire
    extensions[EXT_POSITION] = len(preceding)
    return extensions


def _build_device(root: Element, draft: DeviceDraft) -> Device:
    """Équipement NIR validé."""
    extensions: dict[str, JsonValue] = {
        EXT_DEVICE_ENTRY: draft.entry,
        EXT_HOSTNAME: draft.hostname is not None,
        EXT_CONFIG_ATTRIBUTES: {str(k): str(v) for k, v in root.attrib.items()},
    }
    return Device(
        id=draft.device_id,
        name=draft.hostname or draft.entry,
        vendor=Vendor.PALOALTO,
        os_version=root.get("version"),
        vendor_extensions=extensions,
        contexts=tuple(ctx.build() for ctx in draft.contexts),
    )
