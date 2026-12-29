"""Renderer FortiOS : NIR vers sauvegarde texte FortiGate (ADR-0016).

Ordre de construction : en-tête, sections globales (administration, interfaces), puis pour
chaque VDOM ses zones, objets, IP virtuelles, politiques et routes ; enfin, réinsertion des blocs
conservés tels quels à leur emplacement d'origine (entrée remise à son rang). En mode
multi-VDOM, la déclaration ``config vdom`` et la section ``config global`` encadrent le tout,
comme dans une sauvegarde FortiOS. Rien n'est jamais envoyé à un équipement.
"""

from __future__ import annotations

import re
from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model import secrets
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.policy import Context, Device, UnparsedBlock
from fwaudit.model.report import Severity
from fwaudit.renderers.base import RenderResult
from fwaudit.renderers.foreign import Traits, localize
from fwaudit.renderers.fortinet import admin, network, objects
from fwaudit.renderers.fortinet.policy import PolicyWriter, render_vips
from fwaudit.renderers.fortinet.state import Names, RenderState, is_ipv6_value
from fwaudit.vendors import fortinet_cli as cli
from fwaudit.vendors.fortinet import (
    EXT_AFTER_POLICY,
    EXT_HEADER,
    EXT_HOSTNAME,
    EXT_PATH,
    EXT_POSITION,
    EXT_REPEAT,
    EXT_SERVICES_ONLY,
    EXT_VDOM_MODE,
    PARSER_NAME,
    POLICY_SECTION,
)
from fwaudit.vendors.fortinet_cli import Node, new_config, new_entry

FILENAME: Final = "fortigate-backup.conf"


TRAITS: Final = Traits(
    vendor=Vendor.FORTINET,
    label="FortiOS",
    invalid=re.compile(r"[<>()#'\"\\\x00-\x1f]"),
    reserved=frozenset({"any", "all", "none", "always"}),
    max_object=79,
    max_rule=35,
    max_zone=35,
    unsupported=objects.unsupported,
    is_ipv6=lambda address: is_ipv6_value(address.value),
)


class FortiosRenderer:
    """Renderer FortiOS (sauvegarde texte complète)."""

    name = PARSER_NAME
    vendor = Vendor.FORTINET

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la sauvegarde FortiOS du premier équipement du document.

        Raises:
            ValidationError: document sans équipement.
        """
        if not document.devices:
            msg = "document NIR sans équipement"
            raise ValidationError(msg)
        localized = localize(document, TRAITS)
        document = localized.document
        state = RenderState(issues=localized.issues)
        device = document.devices[0]
        if len(document.devices) > 1:
            state.issue(
                Severity.WARNING,
                "devices",
                f"{len(document.devices)} équipements : seul « {device.name} » est rendu.",
            )
        root = _render_device(device, state)
        text = cli.dump(root)
        count = text.count(secrets.MARKER_PREFIX)
        if count:
            state.issue(
                Severity.WARNING,
                "secrets.markers",
                f"{count} secret(s) remplacé(s) par un marqueur : à compléter avant chargement.",
            )
        return RenderResult(
            text=text,
            filename=FILENAME,
            media_type="text/plain",
            report=localized.report(state.issues),
        )


def _management(device: Device) -> Context | None:
    """Contexte portant l'administration complète (pas seulement des services d'interface)."""
    for context in device.contexts:
        access = context.admin_access
        if access is not None and not access.vendor_extensions.get(EXT_SERVICES_ONLY):
            return context
    return None


def _render_device(device: Device, state: RenderState) -> Node:
    extensions = device.vendor_extensions
    vdom_mode = bool(extensions.get(EXT_VDOM_MODE)) or len(device.contexts) > 1
    root = Node("root")
    header = extensions.get(EXT_HEADER)
    root.header = [str(line) for line in header] if isinstance(header, list) else []
    hostname = device.name if extensions.get(EXT_HOSTNAME, True) else None
    global_node = new_config(root, "global") if vdom_mode else root
    vdom_parent = new_config(root, "vdom") if vdom_mode else root
    management = _management(device)
    access = management.admin_access if management is not None else None
    sections = admin.stored_sections(access, hostname)
    if sections is not None:
        admin.insert_sections(global_node, sections, "global")
    elif access is not None:
        admin.synthesize(global_node, access, hostname, state)
    elif not vdom_mode and not root.header:
        # Sans en-tête ni administration (politique FMC…), rien n'identifierait une sauvegarde.
        new_config(root, "system global")
    containers: dict[str, Node] = {}
    network.render_interfaces(global_node, device.contexts, state)
    for context in device.contexts:
        container = new_entry(vdom_parent, context.name) if vdom_mode else root
        containers[context.name] = container
        _render_context(container, context, state)
        if context is management and sections is not None:
            admin.insert_sections(container, sections, "vdom")
    for context in device.contexts:
        _reinsert_unparsed(root, containers[context.name], context, state)
    if vdom_mode:
        _declare_vdoms(root, device)
    return root


def _render_context(parent: Node, context: Context, state: RenderState) -> None:
    """Sections d'un VDOM, dans l'ordre d'une sauvegarde FortiOS."""
    names = Names.of(context)
    network.render_zones(parent, context, names)
    objects.render_addresses(parent, context, names, state)
    objects.render_services(parent, context, names, state)
    objects.render_schedules(parent, context, state)
    objects.render_pools(parent, context)
    render_vips(parent, context, names)
    objects.render_vip_groups(parent, context, names)
    PolicyWriter(parent, names, state).write(context)
    network.render_routes(parent, context, names)


def _declare_vdoms(root: Node, device: Device) -> None:
    """Déclaration ``config vdom`` (entrées vides) placée en tête, avant ``config global``."""
    declaration = Node("config", cli.tokens(["vdom"]), parent=root)
    for context in device.contexts:
        declaration.children.append(
            Node("edit", [cli.Token(context.name, quoted=True)], parent=declaration)
        )
    root.children.insert(0, declaration)


def _ancestors(root: Node, container: Node, names: list[str]) -> Node:
    """Bloc désigné par un chemin d'ancêtres (VDOM, ``global``…), créé au besoin."""
    node = root
    if len(names) >= 2 and names[0] == "vdom" and container is not root:  # noqa: PLR2004
        node, names = container, names[2:]
    for name in names:
        if node.kind == "config":
            found = next((c for c in node.children if c.kind == "edit" and c.name == name), None)
            node = found if found is not None else new_entry(node, name)
        else:
            node = new_config(node, name)
    return node


def _section(parent: Node, name: str) -> Node | None:
    """Dernière section ``config name`` de ``parent``."""
    found = [c for c in parent.children if c.kind == "config" and c.name == name]
    return found[-1] if found else None


def _same_path(root: Node, parent: Node, name: str) -> list[Node]:
    """Sections ``config name`` de même chemin que sous ``parent``, dans l'ordre du fichier."""
    key = [*cli.path_names(parent), parent.name] if parent.kind != "root" else []
    return [
        node
        for node in cli.walk(root)
        if node.kind == "config" and node.name == name and cli.path_names(node) == key
    ]


def _insert_section(
    parent: Node, node: Node, after_policy: bool, after: Node | None = None
) -> None:
    """Insère une section à sa place.

    À la suite de ``after`` (section répétée), sinon en fin de conteneur si elle suivait les
    politiques dans l'original, sinon juste avant ``firewall policy``.
    """
    policy = next(
        (c for c in parent.children if c.kind == "config" and c.name == POLICY_SECTION), None
    )
    node.parent = parent
    if after is not None:
        parent.children.insert(parent.children.index(after) + 1, node)
    elif not after_policy and policy is not None:
        parent.children.insert(parent.children.index(policy), node)
    else:
        parent.children.append(node)


def _insert_entry(section: Node, child: Node, position: object) -> None:
    """Insère une entrée à son rang d'origine parmi les entrées sœurs."""
    child.parent = section
    edits = [index for index, node in enumerate(section.children) if node.kind == "edit"]
    rank = position if isinstance(position, int) else len(edits)
    index = edits[rank] if rank < len(edits) else len(section.children)
    same = [
        i
        for i, node in enumerate(section.children)
        if node.kind == "edit" and node.name == child.name
    ]
    if same:  # doublon : toujours après l'entrée qu'il répète, qui reste la seule lue
        index = max(index, same[-1] + 1)
    section.children.insert(index, child)


def _place(root: Node, container: Node, block: UnparsedBlock) -> None:
    """Réinsère un bloc conservé (section entière ou entrée isolée) à sa place d'origine."""
    extensions = block.vendor_extensions
    path = extensions.get(EXT_PATH)
    names = [str(name) for name in path] if isinstance(path, list) else []
    after_policy = extensions.get(EXT_AFTER_POLICY) is True
    nodes = cli.parse_fragment(block.text)
    if not nodes or nodes[0].kind != "edit" or not names:
        parent = _ancestors(root, container, names)
        for node in nodes:
            _insert_section(parent, node, after_policy)
        return
    parent = _ancestors(root, container, names[:-1])
    repeat = extensions.get(EXT_REPEAT)
    occurrence = repeat if isinstance(repeat, int) else 0
    sections = _same_path(root, parent, names[-1])
    section = sections[occurrence] if occurrence < len(sections) else None
    if section is None:
        last = sections[-1] if sections else None
        section = Node("config", cli.tokens(names[-1].split()))
        target = last.parent if last is not None and last.parent is not None else parent
        _insert_section(target, section, after_policy, after=last)
    for child in nodes:
        _insert_entry(section, child, extensions.get(EXT_POSITION))


def _reinsert_unparsed(root: Node, container: Node, context: Context, state: RenderState) -> None:
    """Réinsère les blocs FortiOS conservés, dans l'ordre du document d'origine.

    Un bloc venu d'un autre constructeur (ou illisible) n'est pas réinjecté : il est signalé.
    """
    for block in context.unparsed:
        try:
            if not isinstance(block.vendor_extensions.get(EXT_PATH), list):
                raise ValidationError("bloc non FortiOS")
            _place(root, container, block)
        except ValidationError:
            state.issue(
                Severity.LOSS,
                "unparsed",
                f"Bloc conservé « {block.name} » sans équivalent FortiOS : non écrit.",
                block.id,
            )
