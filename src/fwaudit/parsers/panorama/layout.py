"""Lecture de la structure d'un export Panorama : device groups, hiérarchie, membres, templates.

Ce module ne construit aucun élément NIR : il repère, dans l'arbre XML, ce qui détermine la
politique effective de chaque pare-feu géré. Les chemins utilisés figurent dans les
« points à vérifier » de ``docs/PLAN.md``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fwaudit.core.xml import Element
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ParseState

#: vsys retenu quand un membre de device group n'en précise aucun.
DEFAULT_VSYS = "vsys1"


@dataclass
class Layout:
    """Structure d'un export Panorama.

    Attributes:
        shared: section ``<shared>`` (objets et règles communs), si présente.
        groups: device groups par nom, dans l'ordre du document.
        parents: parent de chaque device group qui en déclare un.
        templates: templates par nom.
        stacks: piles de templates par nom.
    """

    shared: Element | None
    groups: dict[str, Element] = field(default_factory=dict)
    parents: dict[str, str] = field(default_factory=dict)
    templates: dict[str, Element] = field(default_factory=dict)
    stacks: dict[str, Element] = field(default_factory=dict)


@dataclass(frozen=True)
class TemplateBinding:
    """Templates appliqués à un pare-feu.

    Attributes:
        name: nom de la pile (ou du template cité directement).
        configs: sections ``<config>`` superposées, la plus prioritaire d'abord.
        variables: sections ``<variable>``, la plus prioritaire d'abord.
    """

    name: str
    configs: tuple[Element, ...]
    variables: tuple[Element, ...]


def read_layout(state: ParseState, root: Element, panorama: Element) -> Layout:
    """Repère les device groups, leur hiérarchie, les templates et les piles.

    Les templates et piles sont repérés sans être marqués compris : seuls ceux qu'un pare-feu
    utilise le deviennent (voir :func:`mark_used`) ; les autres restent des blocs conservés.
    """
    walker = state.walker
    layout = Layout(shared=walker.child(root, "shared"))
    groups = walker.entries(panorama, "device-group")
    layout.groups = {entry.get("name", ""): entry for entry in groups}
    for tag, target in (("template", layout.templates), ("template-stack", layout.stacks)):
        container = walker.child(panorama, tag)  # visité : seules ses entrées comptent
        for entry in container.findall("entry") if container is not None else ():
            name = entry.get("name")
            if name and name not in target:
                target[name] = entry
    readonly = walker.child(root, "readonly")
    if readonly is not None:
        walker.consume(readonly)  # métadonnées de Panorama (identifiants, hiérarchie)
        for entry in readonly.findall("devices/entry/device-group/entry"):
            parent = (entry.findtext("parent-dg") or "").strip()
            if entry.get("name") and parent:
                layout.parents[entry.get("name", "")] = parent
    return layout


def chain(state: ParseState, layout: Layout, name: str) -> list[str]:
    """Device groups de la racine jusqu'à ``name`` inclus.

    Un parent inconnu ou un cycle arrête la remontée (avertissement) : la politique est alors
    calculée sur la partie connue de la hiérarchie.
    """
    path = [name]
    current = name
    while current in layout.parents:
        parent = layout.parents[current]
        if parent in path or parent not in layout.groups:
            reason = "cycle" if parent in path else "parent inconnu"
            state.issue(
                Severity.WARNING,
                "panorama.hierarchy",
                f"Device group « {current} » : {reason} (« {parent} »), hiérarchie tronquée.",
            )
            break
        path.append(parent)
        current = parent
    return list(reversed(path))


def memberships(state: ParseState, layout: Layout) -> dict[str, dict[str, str]]:
    """Pare-feu gérés : numéro de série → {vsys → device group}, dans l'ordre du document."""
    walker = state.walker
    members: dict[str, dict[str, str]] = {}
    for group, entry in layout.groups.items():
        for device in walker.entries(entry, "devices"):
            serial = device.get("name", "")
            names = [v.get("name", "") for v in walker.entries(device, "vsys")] or [DEFAULT_VSYS]
            for vsys in names:
                assigned = members.setdefault(serial, {})
                if vsys in assigned:
                    state.issue(
                        Severity.WARNING,
                        "panorama.membership",
                        f"Pare-feu « {serial} » ({vsys}) membre de « {assigned[vsys]} » et de "
                        f"« {group} » : seul le premier est retenu.",
                    )
                    continue
                assigned[vsys] = group
    return members


def attached(layout: Layout) -> list[str]:
    """Numéros de série que citent les piles et les templates, dans l'ordre du document."""
    entries = (*layout.stacks.values(), *layout.templates.values())
    found = (d.get("name") for entry in entries for d in entry.findall("devices/entry"))
    return list(dict.fromkeys(name for name in found if name))


def _cites(entry: Element, serial: str) -> bool:
    """Vrai si la pile ou le template ``entry`` cite le pare-feu ``serial``."""
    return any(d.get("name") == serial for d in entry.findall("devices/entry"))


def binding(layout: Layout, serial: str) -> TemplateBinding | None:
    """Templates du pare-feu : sa pile, à défaut un template qui le cite directement."""
    for name, stack in layout.stacks.items():
        if _cites(stack, serial):
            return _stack_binding(layout, name, stack, serial)
    for name, template in layout.templates.items():
        if _cites(template, serial):
            configs = tuple(c for c in template.findall("config")[:1])
            return TemplateBinding(name, configs, tuple(template.findall("variable")[:1]))
    return None


def _stack_binding(layout: Layout, name: str, stack: Element, serial: str) -> TemplateBinding:
    """Couches d'une pile : sa propre configuration, puis ses templates dans l'ordre."""
    members = [(m.text or "").strip() for m in stack.findall("templates/member")]
    templates = [layout.templates[m] for m in members if m in layout.templates]
    configs = [*stack.findall("config")[:1]]
    configs.extend(c for t in templates for c in t.findall("config")[:1])
    device = next((d for d in stack.findall("devices/entry") if d.get("name") == serial), None)
    variables = [*(device.findall("variable")[:1] if device is not None else [])]
    variables.extend(stack.findall("variable")[:1])
    variables.extend(v for t in templates for v in t.findall("variable")[:1])
    return TemplateBinding(name, tuple(configs), tuple(variables))


def mark_used(state: ParseState, layout: Layout, used: set[str]) -> None:
    """Marque comprises les piles et templates appliqués à au moins un pare-feu."""
    for name in used:
        for entry in (layout.stacks.get(name), layout.templates.get(name)):
            if entry is not None:
                state.walker.consume(entry)
                for member in entry.findall("templates/member"):
                    template = layout.templates.get((member.text or "").strip())
                    if template is not None:
                        state.walker.consume(template)
