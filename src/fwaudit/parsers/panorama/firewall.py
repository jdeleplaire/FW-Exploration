"""Construction d'un pare-feu géré : objets hérités, politique effective, templates.

La politique et les objets sont lus dans l'export Panorama (device groups et ``shared``). Le
réseau et l'administration sont lus dans la configuration superposée des templates du pare-feu,
avec un parcours distinct : ses éléments non compris deviennent des blocs conservés du pare-feu.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fwaudit.core.xml import Element
from fwaudit.model.base import make_id
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto import network
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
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
from fwaudit.parsers.paloalto.walker import Walker
from fwaudit.parsers.panorama.layout import Layout, TemplateBinding, binding, chain
from fwaudit.parsers.panorama.policy import EffectivePolicy, Layer, RuleTracker, layers
from fwaudit.parsers.panorama.templates import (
    VARIABLE_PREFIX,
    Overlay,
    read_variables,
    substitute,
    superpose,
)
from fwaudit.vendors.paloalto import DEVICE_GROUP, EXT_DEVICE_GROUP, EXT_PANORAMA, EXT_SCOPE


@dataclass(frozen=True)
class TemplateView:
    """Configuration superposée des templates d'un pare-feu, prête à analyser.

    Attributes:
        binding: pile ou template appliqué.
        state: état d'analyse propre à la configuration superposée.
        root: racine ``<config>`` superposée.
        device: entrée ``devices/entry`` de la configuration superposée, si présente.
    """

    binding: TemplateBinding
    state: ParseState
    root: Element
    device: Element | None

    def vsys(self, name: str) -> Element | None:
        """Entrée ``vsys`` nommée ``name`` dans la configuration superposée."""
        if self.device is None:
            return None
        return next(
            (v for v in self.state.walker.entries(self.device, "vsys") if v.get("name") == name),
            None,
        )


def _template_view(state: ParseState, layout: Layout, serial: str) -> TemplateView | None:
    """Superpose les templates du pare-feu et résout ses variables."""
    bound = binding(layout, serial)
    if bound is None or not bound.configs:
        state.issue(
            Severity.INFO,
            "panorama.no-template",
            f"Pare-feu « {serial} » : aucun template, zones, interfaces et administration "
            "inconnues.",
        )
        return None
    overlay: Overlay = superpose(bound.configs)
    for name in substitute(overlay, read_variables(bound.variables)):
        state.issue(
            Severity.WARNING,
            "panorama.variable",
            f"Pare-feu « {serial} » : variable « {name} » sans valeur, conservée telle quelle.",
        )
    tstate = ParseState(
        Walker(overlay.root),
        state.filename,
        state.fingerprint_key,
        state.issues,
        overlay.origins,
        state.declared,
        managed=True,
    )
    tstate.walker.child(overlay.root, "shared")  # objets de template : lus par sections
    device = next(iter(tstate.walker.entries(overlay.root, "devices")), None)
    return TemplateView(bound, tstate, overlay.root, device)


@dataclass
class FirewallBuilder:
    """Construction d'un pare-feu géré.

    Attributes:
        state: état d'analyse de l'export Panorama.
        layout: structure de l'export.
        tracker: suivi des règles appliquées.
        groups_used: device groups intervenant dans la politique d'au moins un pare-feu.
    """

    state: ParseState
    layout: Layout
    tracker: RuleTracker
    groups_used: set[str] = field(default_factory=set)

    def build(self, serial: str, assignments: dict[str, str]) -> tuple[DeviceDraft, str | None]:
        """Pare-feu ``serial`` ; ``assignments`` associe chaque vsys à son device group.

        Returns:
            Le pare-feu en construction et le nom de sa pile de templates.
        """
        draft = DeviceDraft(entry=serial, device_id=make_id("device", "paloalto-panorama", serial))
        view = _template_view(self.state, self.layout, serial)
        memberships: list[dict[str, str]] = []
        imports: list[list[str]] = []
        for vsys, group in assignments.items():
            ctx, chain_layers = self._context(draft, vsys, group)
            membership, imported = self._zones(ctx, view)  # avant les règles qui les citent
            EffectivePolicy(self.state, ctx, chain_layers, serial, self.tracker).build()
            draft.contexts.append(ctx)
            memberships.append(membership)
            imports.append(imported)
        if view is not None:
            self._device_settings(draft, view, memberships, imports)
        return draft, view.binding.name if view is not None else None

    def _context(
        self, draft: DeviceDraft, vsys: str, group: str
    ) -> tuple[ContextBuilder, list[Layer]]:
        """Contexte d'un vsys avec ses objets hérités ; retourne aussi ses sections de règles."""
        ctx = ContextBuilder(
            make_id("context", draft.device_id, vsys), vsys, self.state, draft.device_id
        )
        ctx.object_extensions = {EXT_PANORAMA: True}
        add_predefined_services(ctx)
        if self.layout.shared is not None:
            parse_objects(self.state, ctx, self.layout.shared, shared=True)
        names = chain(self.state, self.layout, group)
        self.groups_used.update(names)
        groups = [(name, self.layout.groups[name]) for name in names]
        # Objets simples de la racine vers la feuille (le plus bas l'emporte), puis les groupes,
        # résolus dans l'espace de noms final, comme sur le pare-feu.
        for parse in (parse_simple_objects, parse_groups):
            for name, element in groups:
                ctx.local_scope = f"{ctx.context_id}/{DEVICE_GROUP}/{name}"
                ctx.local_extensions = {EXT_SCOPE: DEVICE_GROUP, EXT_DEVICE_GROUP: name}
                parse(self.state, ctx, element, shared=False)
        return ctx, layers(self.layout.shared, groups)

    @staticmethod
    def _zones(ctx: ContextBuilder, view: TemplateView | None) -> tuple[dict[str, str], list[str]]:
        """Zones du vsys (templates) ; retourne aussi les interfaces importées."""
        node = view.vsys(ctx.name) if view is not None else None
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
        view: TemplateView,
        memberships: list[dict[str, str]],
        imports: list[list[str]],
    ) -> None:
        """Interfaces, routes et administration issues des templates."""
        tstate = view.state
        if view.device is not None:
            model = network.NetworkModel()
            network.parse_interfaces(tstate, view.device, model)
            network.parse_routes(tstate, view.device, model, draft.device_id)
            assign_network(tstate, draft, model, memberships, imports)
            profiles = network.read_management_profiles(view.device)
            assign_admin(tstate, view.root, view.device, draft, profiles)
            parse_system(tstate, draft.contexts[0], view.device)
            if (draft.hostname or "").startswith(VARIABLE_PREFIX):
                draft.hostname = (
                    None  # variable sans valeur : le numéro de série nomme l'équipement
                )
        report_rejected(tstate)
        first = draft.contexts[0]
        attach_unparsed(tstate, lambda _steps: first)
