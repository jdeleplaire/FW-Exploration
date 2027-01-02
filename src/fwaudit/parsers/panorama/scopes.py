"""Arborescence de Panorama dans le modèle neutre : device groups, templates et piles."""

from __future__ import annotations

from fwaudit.model.base import OriginLevel
from fwaudit.model.scope import ConfigScope, ScopeRef
from fwaudit.parsers.paloalto.builder import ParseState
from fwaudit.parsers.panorama.firewall import Placement
from fwaudit.parsers.panorama.layout import Layout, chain

_SHARED = ScopeRef(level=OriginLevel.SHARED)


def _group(name: str) -> ScopeRef:
    return ScopeRef(level=OriginLevel.DEVICE_GROUP, name=name)


def _template(name: str) -> ScopeRef:
    return ScopeRef(level=OriginLevel.TEMPLATE, name=name)


def build_scopes(
    state: ParseState, layout: Layout, placements: list[Placement]
) -> tuple[ConfigScope, ...]:
    """Niveaux de l'export, chaque parent avant ses enfants.

    Les niveaux qu'aucun pare-feu n'utilise y figurent, sans contexte : ils ne sont pas audités.
    """
    everyone = tuple(p.context_id for p in placements if p.groups)
    scopes = [ConfigScope(ref=_SHARED, contexts=everyone)]
    chains = {name: chain(state, layout, name) for name in layout.groups}
    order = {name: rank for rank, name in enumerate(layout.groups)}
    for name in sorted(chains, key=lambda n: [order[part] for part in chains[n]]):
        scopes.append(
            ConfigScope(
                ref=_group(name),
                inherits=(*(_group(p) for p in reversed(chains[name][:-1])), _SHARED),
                assigned=tuple(p.context_id for p in placements if p.groups[-1:] == (name,)),
                contexts=tuple(p.context_id for p in placements if name in p.groups),
            )
        )
    return (*scopes, *_templates(layout, placements))


def _templates(layout: Layout, placements: list[Placement]) -> list[ConfigScope]:
    """Templates, puis piles ; un nom de pile l'emporte, comme à l'application."""
    members = {
        name: [
            member
            for node in stack.findall("templates/member")
            if (member := (node.text or "").strip()) in layout.templates
        ]
        for name, stack in layout.stacks.items()
    }
    scopes: list[ConfigScope] = []
    for name in layout.templates:
        users = {stack for stack, used in members.items() if name in used}
        direct = {name} - layout.stacks.keys()
        scopes.append(
            ConfigScope(
                ref=_template(name),
                assigned=tuple(p.context_id for p in placements if p.templates in direct),
                contexts=tuple(p.context_id for p in placements if p.templates in users | direct),
            )
        )
    for name, used in members.items():
        contexts = tuple(p.context_id for p in placements if p.templates == name)
        scopes.append(
            ConfigScope(
                ref=ScopeRef(level=OriginLevel.TEMPLATE_STACK, name=name),
                inherits=tuple(dict.fromkeys(_template(member) for member in used)),
                assigned=contexts,
                contexts=contexts,
            )
        )
    return scopes
