"""Construction d'un pare-feu géré : objets hérités, politique effective, templates.

La politique et les objets sont lus dans l'export Panorama (device groups et ``shared``). Le
réseau et l'administration sont lus dans la configuration superposée des templates du pare-feu et,
si elle est fournie, de sa configuration propre, avec un parcours distinct : ses éléments non
compris deviennent des blocs conservés du pare-feu.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import pairwise
from typing import Final

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.core.xml import Element
from fwaudit.model.base import make_id
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto import network
from fwaudit.parsers.paloalto.builder import ContextBuilder, LocalFile, ParseState
from fwaudit.parsers.paloalto.objects import (
    add_predefined_services,
    parse_groups,
    parse_objects,
    parse_simple_objects,
)
from fwaudit.parsers.paloalto.parser import (
    DeviceDraft,
    assign_admin,
    assign_network,
    attach_unparsed,
    report_rejected,
)
from fwaudit.parsers.paloalto.system import parse_system
from fwaudit.parsers.paloalto.walker import PathStep, Walker, path_steps
from fwaudit.parsers.panorama.layout import (
    DEFAULT_VSYS,
    Layout,
    TemplateBinding,
    binding,
    chain,
)
from fwaudit.parsers.panorama.local import LocalConfig
from fwaudit.parsers.panorama.policy import MAIN, EffectivePolicy, Layer, RuleTracker, layers
from fwaudit.parsers.panorama.templates import (
    VARIABLE_PREFIX,
    Overlay,
    apply_local,
    read_variables,
    substitute,
    superpose,
)
from fwaudit.vendors.paloalto import (
    DEVICE_GROUP,
    EXT_DEVICE_GROUP,
    EXT_PANORAMA,
    EXT_SCOPE,
    SHARED,
)

#: Réglages locaux cités dans le rapport, par pare-feu.
_MAX_OVERRIDES: Final = 10


@dataclass(frozen=True)
class DeviceView:
    """Configuration superposée d'un pare-feu : ses templates, puis sa configuration propre.

    Attributes:
        binding: pile ou template appliqué, s'il y en a un.
        state: état d'analyse propre à la configuration superposée.
        root: racine ``<config>`` superposée.
        device: entrée ``devices/entry`` de la configuration superposée, si présente.
        local: la configuration propre du pare-feu en fait partie.
    """

    binding: TemplateBinding | None
    state: ParseState
    root: Element
    device: Element | None
    local: bool

    def vsys(self, name: str) -> Element | None:
        """Entrée ``vsys`` nommée ``name`` dans la configuration superposée."""
        if self.device is None:
            return None
        return next(
            (v for v in self.state.walker.entries(self.device, "vsys") if v.get("name") == name),
            None,
        )


def _overlay(
    state: ParseState, bound: TemplateBinding | None, serial: str, local: LocalConfig | None
) -> Overlay | None:
    """Superpose templates et configuration propre ; résout les variables des templates."""
    if bound is None or not bound.configs:
        absent = "" if local else ", zones, interfaces et administration inconnues"
        state.issue(
            Severity.INFO,
            "panorama.no-template",
            f"Pare-feu « {serial} » : aucun template{absent}.",
        )
        return superpose((local.root,)) if local is not None else None
    overlay = superpose(bound.configs)
    for name in substitute(overlay, read_variables(bound.variables)):
        state.issue(
            Severity.WARNING,
            "panorama.variable",
            f"Pare-feu « {serial} » : variable « {name} » sans valeur, conservée telle quelle.",
        )
    if local is not None:
        _report_overrides(state, serial, apply_local(overlay, local.root))
    return overlay


def _report_overrides(state: ParseState, serial: str, replaced: list[Element]) -> None:
    """Signale les réglages de template remplacés par une valeur propre au pare-feu."""
    if not replaced:
        return
    paths = ["/".join(name or tag for tag, name in path_steps(n)[3:]) for n in replaced]
    shown = ", ".join(f"« {path} »" for path in paths[:_MAX_OVERRIDES])
    more = f" et {len(paths) - _MAX_OVERRIDES} autres" if len(paths) > _MAX_OVERRIDES else ""
    state.issue(
        Severity.INFO,
        "panorama.local-override",
        f"Pare-feu « {serial} » : {len(paths)} réglage(s) de template remplacé(s) par une valeur "
        f"locale : {shown}{more}.",
    )


def _device_view(
    state: ParseState, layout: Layout, serial: str, local: LocalConfig | None
) -> DeviceView | None:
    """Configuration superposée du pare-feu, ou ``None`` s'il n'a ni template ni fichier."""
    bound = binding(layout, serial)
    overlay = _overlay(state, bound, serial, local)
    if overlay is None:
        return None
    tstate = ParseState(
        Walker(overlay.root),
        state.filename,
        state.fingerprint_key,
        state.issues,
        overlay.origins,
        {**state.declared, **local.declared} if local is not None else state.declared,
        managed=True,
        local=LocalFile(local.root, local.filename) if local is not None else None,
    )
    tstate.walker.child(overlay.root, "shared")  # objets de template : lus par sections
    device = next(iter(tstate.walker.entries(overlay.root, "devices")), None)
    return DeviceView(bound, tstate, overlay.root, device, local is not None)


@dataclass(frozen=True)
class ObjectLevel:
    """Niveau qui définit des objets visibles d'un vsys.

    Attributes:
        state: état d'analyse du fichier porteur.
        element: conteneur des objets.
        scope: portée de leurs identifiants.
        extensions: extensions qui disent leur provenance.
        pushed: objets venus de Panorama.
    """

    state: ParseState
    element: Element
    scope: str
    extensions: dict[str, JsonValue]
    pushed: bool


@dataclass(frozen=True)
class Placement:
    """Rattachement d'un contexte aux niveaux de Panorama.

    Attributes:
        context_id: contexte.
        groups: device groups, de la racine vers la feuille ; vide s'il n'en a pas.
        templates: pile ou template appliqué au pare-feu, s'il y en a un.
    """

    context_id: str
    groups: tuple[str, ...]
    templates: str | None


@dataclass
class FirewallBuilder:
    """Construction d'un pare-feu géré.

    Attributes:
        state: état d'analyse de l'export Panorama.
        layout: structure de l'export.
        tracker: suivi des règles appliquées.
        placements: rattachement de chaque contexte construit.
    """

    state: ParseState
    layout: Layout
    tracker: RuleTracker
    placements: list[Placement] = field(default_factory=list)

    def build(
        self, serial: str, assignments: dict[str, str], local: LocalConfig | None = None
    ) -> tuple[DeviceDraft, str | None]:
        """Pare-feu ``serial`` ; ``assignments`` associe chaque vsys à son device group.

        Un vsys de la configuration propre qui n'est dans aucun device group ne reçoit rien de
        Panorama : seule sa politique locale compte.

        Returns:
            Le pare-feu en construction et le nom de sa pile de templates.
        """
        draft = DeviceDraft(entry=serial, device_id=make_id("device", "paloalto-panorama", serial))
        view = _device_view(self.state, self.layout, serial, local)
        templates = view.binding.name if view is not None and view.binding is not None else None
        memberships: list[dict[str, str]] = []
        imports: list[list[str]] = []
        alone = [v for v in local.vsys() if v not in assignments] if local is not None else []
        groups: dict[str, str | None] = {**assignments, **dict.fromkeys(alone)}
        for vsys, group in (groups or {DEFAULT_VSYS: None}).items():
            node = view.vsys(vsys) if view is not None else None
            names = chain(self.state, self.layout, group) if group is not None else []
            ctx, chain_layers = self._context(draft, vsys, names, view, node)
            membership, imported = self._zones(ctx, view, node)  # avant les règles qui les citent
            EffectivePolicy(self.state, ctx, chain_layers, serial, self.tracker).build()
            draft.contexts.append(ctx)
            memberships.append(membership)
            imports.append(imported)
            self.placements.append(Placement(ctx.context_id, tuple(names), templates))
        if view is not None:
            self._device_settings(draft, view, memberships, imports)
        return draft, templates

    def _context(
        self,
        draft: DeviceDraft,
        vsys: str,
        names: list[str],
        view: DeviceView | None,
        node: Element | None,
    ) -> tuple[ContextBuilder, list[Layer]]:
        """Contexte d'un vsys avec ses objets ; retourne aussi ses sections de règles."""
        ctx = ContextBuilder(
            make_id("context", draft.device_id, vsys), vsys, self.state, draft.device_id
        )
        ctx.object_extensions = {EXT_PANORAMA: True}
        add_predefined_services(ctx)
        shared = self.layout.shared if names else None
        if shared is not None:
            parse_objects(self.state, ctx, shared, shared=True)
        groups = [(name, self.layout.groups[name]) for name in names]
        levels = [
            ObjectLevel(
                self.state,
                element,
                f"{ctx.context_id}/{DEVICE_GROUP}/{name}",
                {EXT_SCOPE: DEVICE_GROUP, EXT_DEVICE_GROUP: name},
                pushed=True,
            )
            for name, element in groups
        ]
        local = None
        if view is not None and view.local:
            levels.extend(_local_levels(ctx, view, node))
            element = node if node is not None else xml.new_element("vsys")
            local = Layer(element, MAIN, state=view.state)
        # Objets simples de la racine vers la feuille, puis du pare-feu (le dernier l'emporte),
        # puis les groupes, résolus dans l'espace de noms final, comme sur le pare-feu.
        for parse in (parse_simple_objects, parse_groups):
            for level in levels:
                ctx.local_scope = level.scope
                ctx.local_extensions = level.extensions
                ctx.object_extensions = {EXT_PANORAMA: True} if level.pushed else {}
                parse(level.state, ctx, level.element, shared=False)
        return ctx, layers(shared, groups, local)

    @staticmethod
    def _zones(
        ctx: ContextBuilder, view: DeviceView | None, node: Element | None
    ) -> tuple[dict[str, str], list[str]]:
        """Zones du vsys ; retourne aussi les interfaces importées."""
        if view is None or node is None:
            return {}, []
        membership = network.parse_zones(view.state, ctx, node)
        imported_node = view.state.walker.path(node, "import", "network")
        imported = (
            view.state.walker.members(imported_node, "interface")
            if imported_node is not None
            else None
        )
        return membership, imported or []

    def _device_settings(
        self,
        draft: DeviceDraft,
        view: DeviceView,
        memberships: list[dict[str, str]],
        imports: list[list[str]],
    ) -> None:
        """Interfaces, routes et administration issues des templates et du pare-feu."""
        tstate = view.state
        if view.device is not None:
            model = network.NetworkModel()
            network.parse_interfaces(tstate, view.device, model)
            network.parse_routes(tstate, view.device, model, draft.device_id)
            assign_network(tstate, draft, model, memberships, imports)
            profiles = network.read_management_profiles(tstate, view.device)
            assign_admin(tstate, view.root, view.device, draft, profiles)
            parse_system(tstate, draft.contexts[0], view.device)
            if (draft.hostname or "").startswith(VARIABLE_PREFIX):
                draft.hostname = (
                    None  # variable sans valeur : le numéro de série nomme l'équipement
                )
        report_rejected(tstate)
        attach_unparsed(tstate, lambda steps: _owner(draft, steps))


def _local_levels(ctx: ContextBuilder, view: DeviceView, node: Element | None) -> list[ObjectLevel]:
    """Objets propres au pare-feu : partagés entre ses vsys, puis propres au vsys."""
    shared = view.state.walker.child(view.root, "shared")
    levels: list[ObjectLevel] = []
    if shared is not None:
        scope = f"{ctx.context_id}/local/{SHARED}"
        levels.append(ObjectLevel(view.state, shared, scope, {EXT_SCOPE: SHARED}, pushed=False))
    if node is not None:
        scope = f"{ctx.context_id}/local"
        levels.append(ObjectLevel(view.state, node, scope, {}, pushed=False))
    return levels


def _owner(draft: DeviceDraft, steps: tuple[PathStep, ...]) -> ContextBuilder:
    """Contexte qui reçoit un bloc non compris : son vsys s'il en cite un, sinon le premier."""
    names = {c.name: c for c in draft.contexts}
    for (tag, _), (_, name) in pairwise(steps):
        if tag == "vsys" and name in names:
            return names[name]
    return draft.contexts[0]
