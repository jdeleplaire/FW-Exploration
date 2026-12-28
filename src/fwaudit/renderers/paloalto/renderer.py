"""Renderer PAN-OS : NIR vers ``running-config.xml`` (ADR-0012).

Ordre de construction : racine et comptes, objets partagés (écrits une seule fois), puis pour
chaque équipement le réseau, l'administration et les vsys ; enfin, réinsertion des blocs
conservés tels quels à leur emplacement d'origine. Les secrets sans valeur deviennent des
marqueurs explicites, signalés au rapport : le fichier produit est à compléter avant chargement.
"""

from __future__ import annotations

import re
from typing import Final

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model import secrets
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import AddressSpace, AdminAccess, Context, Device
from fwaudit.model.report import Severity
from fwaudit.renderers.base import RenderResult, foreign_policy_issues, layered_policy_issues
from fwaudit.renderers.foreign import Traits, localize
from fwaudit.renderers.paloalto import admin, network, objects, policy
from fwaudit.renderers.paloalto.tree import Names, RenderState, child, ensure_steps, path
from fwaudit.vendors.paloalto import (
    EXT_CONFIG_ATTRIBUTES,
    EXT_DEVICE_ENTRY,
    EXT_HOSTNAME,
    EXT_IMPLICIT,
    EXT_IMPORT,
    EXT_PATH,
    EXT_POSITION,
    PANORAMA_PARSER_NAME,
)

DEFAULT_CONFIG_VERSION: Final = "11.1.0"
DEFAULT_DEVICE_ENTRY: Final = "localhost.localdomain"
EXT_SERVICES_ONLY: Final = "paloalto.services_only"


TRAITS: Final = Traits(
    vendor=Vendor.PALOALTO,
    label="PAN-OS",
    invalid=re.compile(r"[^A-Za-z0-9 ._-]"),
    reserved=frozenset({"any", "none", "shared", "application-default"}),
    max_object=63,
    max_rule=63,
    max_zone=31,
    unsupported=objects.unsupported,
)


class PanosRenderer:
    """Renderer PAN-OS (``running-config.xml``)."""

    name = "paloalto.panos"
    vendor = Vendor.PALOALTO

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration PAN-OS du document.

        Raises:
            ValidationError: document sans équipement, ou issu d'un export Panorama.
        """
        if not document.devices:
            msg = "document NIR sans équipement"
            raise ValidationError(msg)
        if document.meta.parser == PANORAMA_PARSER_NAME:
            msg = (
                "export natif d'un import Panorama non disponible : la politique par pare-feu ne "
                "permet pas de reconstituer les templates (ADR-0015)"
            )
            raise ValidationError(msg)
        localized = localize(document, TRAITS)
        document = localized.document
        state = RenderState(issues=localized.issues)
        root = _root(document.devices[0])
        main_admin = _main_admin(document.devices[0])
        if main_admin is not None:
            admin.render_accounts(root, main_admin)
        _render_shared(root, document, state)
        for device in document.devices:
            _render_device(root, device, state)
        for device in document.devices:
            _reinsert_unparsed(root, device, state)
        body = xml.to_text(root)
        _report_secrets(body, state)
        return RenderResult(
            text='<?xml version="1.0"?>\n' + body + "\n",
            filename="running-config.xml",
            media_type="application/xml",
            report=localized.report(state.issues),
        )


def _root(device: Device) -> Element:
    """Racine ``<config>`` avec les attributs d'origine (version du schéma PAN-OS)."""
    raw = device.vendor_extensions.get(EXT_CONFIG_ATTRIBUTES)
    attributes = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    attributes.setdefault("version", device.os_version or DEFAULT_CONFIG_VERSION)
    return xml.new_element("config", **attributes)


def _main_admin(device: Device) -> AdminAccess | None:
    """Administration complète de l'équipement (portée par le premier vsys à la lecture)."""
    for ctx in device.contexts:
        admin_access = ctx.admin_access
        if admin_access is not None and not admin_access.vendor_extensions.get(EXT_SERVICES_ONLY):
            return admin_access
    return None


def _render_shared(root: Element, document: NirDocument, state: RenderState) -> None:
    """Objets de ``<shared>`` : la copie du premier contexte fait foi."""
    contexts = [ctx for device in document.devices for ctx in device.contexts]
    if not any(objects.is_shared(e) for ctx in contexts for e in objects._objects(ctx)):
        return
    shared = child(root, "shared")
    objects.render_objects(shared, contexts[0], Names(contexts[0]), state, shared=True)


def _render_device(root: Element, device: Device, state: RenderState) -> None:
    """Un équipement : réseau, administration et vsys."""
    name = str(device.vendor_extensions.get(EXT_DEVICE_ENTRY, DEFAULT_DEVICE_ENTRY))
    node = child(path(root, "devices"), "entry", name)
    network.render_interfaces(node, [i for ctx in device.contexts for i in ctx.interfaces])
    for ctx in device.contexts:
        names = Names(ctx)
        for route in ctx.routes:
            network.render_route(node, route, names)
    main_admin = _main_admin(device)
    hostname = device.name if device.vendor_extensions.get(EXT_HOSTNAME, True) else None
    if main_admin is not None or hostname is not None:
        admin.render_system(node, main_admin or _empty_admin(), hostname)
    for ctx in device.contexts:
        if not (ctx.vendor_extensions.get(EXT_IMPLICIT) and _only_shared(ctx)):
            _render_vsys(path(node, "vsys"), ctx, state)


def _empty_admin() -> AdminAccess:
    """Administration vide (équipement sans paramètres d'administration)."""
    return AdminAccess(id="admin-" + "0" * 24, name="administration")


def _only_shared(ctx: Context) -> bool:
    """Vrai si le contexte implicite ne porte que des objets partagés et aucune règle."""
    local = [e for e in objects._objects(ctx) if objects.renderable(e) and not objects.is_shared(e)]
    return not local and not any(rb.rules for rb in ctx.rulebases)


def _render_vsys(container: Element, ctx: Context, state: RenderState) -> None:
    """Un vsys : interfaces importées, zones, objets locaux, règles de sécurité et NAT."""
    vsys = child(container, "entry", ctx.name)
    names = Names(ctx)
    if ctx.vendor_extensions.get(EXT_IMPORT):
        imported = [i.name for i in ctx.interfaces if not i.vendor_extensions.get(EXT_IMPLICIT)]
        members_node = path(vsys, "import", "network", "interface")
        for interface_name in imported:
            xml.sub_element(members_node, "member", interface_name)
    for zone in ctx.zones:
        if objects.renderable(zone):
            network.render_zone(vsys, zone, names)
    objects.render_objects(vsys, ctx, names, state, shared=False)
    state.issues.extend(layered_policy_issues(ctx))
    state.issues.extend(foreign_policy_issues(ctx, AddressSpace.PRE_NAT, Vendor.PALOALTO))
    profile_types = {p.id: p.profile_type for p in ctx.security_profiles}
    for rulebase in ctx.rulebases:
        rules = path(vsys, "rulebase", "security", "rules") if rulebase.rules else None
        for rule in rulebase.rules:
            policy.render_security_rule(rules, rule, names, profile_types)  # type: ignore[arg-type]
    for nat_rulebase in ctx.nat_rulebases:
        if nat_rulebase.rules:
            rules = path(vsys, "rulebase", "nat", "rules")
            for nat_rule in nat_rulebase.rules:
                policy.render_nat_rule(rules, nat_rule, names)


def _reinsert_unparsed(root: Element, device: Device, state: RenderState) -> None:
    """Réinsère les blocs conservés tels quels à leur emplacement d'origine."""
    for ctx in device.contexts:
        for block in ctx.unparsed:
            steps = block.vendor_extensions.get(EXT_PATH)
            parent = ensure_steps(root, steps) if isinstance(steps, list) else None
            if parent is None or device.vendor != Vendor.PALOALTO:
                state.issue(
                    Severity.LOSS,
                    "unparsed",
                    f"Bloc « {block.name} » d'origine non PAN-OS ou sans emplacement : non rendu.",
                    block.id,
                )
                continue
            _insert(parent, xml.parse_bytes(block.text.encode()), block.vendor_extensions)


def _insert(parent: Element, node: Element, extensions: dict[str, JsonValue]) -> None:
    """Insère un bloc à son rang d'origine parmi les entrées, sinon en dernier."""
    position = extensions.get(EXT_POSITION)
    entries = parent.findall("entry")
    if isinstance(position, int) and position < len(entries):
        entries[position].addprevious(node)
    else:
        parent.append(node)


def _report_secrets(body: str, state: RenderState) -> None:
    """Signale les marqueurs de secrets à remplacer avant chargement."""
    count = body.count(secrets.MARKER_PREFIX)
    if count:
        state.issue(
            Severity.WARNING,
            "secret.marker",
            f"{count} secret(s) remplacé(s) par un marqueur « {secrets.MARKER_PREFIX}… » : "
            "à ressaisir avant tout chargement sur l'équipement.",
        )
