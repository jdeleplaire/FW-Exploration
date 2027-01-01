"""Politique poussée par Panorama, lue dans la configuration d'un pare-feu géré.

Une configuration fusionnée ou enrichie porte, à côté de la politique locale, une section
``panorama`` : objets, pré-règles et post-règles, pour tous les vsys ou par vsys. L'évaluation suit
l'ordre du pare-feu : pré-règles, règles locales, post-règles, règles par défaut.

L'emplacement de cette section n'est pas documenté publiquement : les deux formes connues sont
acceptées, et sont à confirmer sur un fichier réel (voir ``docs/PLAN.md``).
"""

from __future__ import annotations

from typing import Final

from fwaudit.core.xml import Element
from fwaudit.parsers.paloalto.builder import ContextBuilder, ParseState
from fwaudit.parsers.paloalto.objects import parse_objects
from fwaudit.vendors.paloalto import EXT_PANORAMA

PUSHED: Final = "panorama"


def pushed_layers(state: ParseState, root: Element, vsys: str) -> list[Element]:
    """Conteneurs poussés qui concernent ``vsys`` : commun, puis propre au vsys."""
    walker = state.walker
    found: list[Element] = []
    for path in ((PUSHED,), ("policy", PUSHED)):
        if root.find("/".join(path)) is None:
            continue
        container = walker.path(root, *path)
        if container is None:
            continue
        found.append(container)
        found.extend(e for e in walker.entries(container, "vsys") if e.get("name") == vsys)
    return found


def parse_pushed_objects(state: ParseState, ctx: ContextBuilder, layers: list[Element]) -> None:
    """Objets poussés ; un objet local de même nom, lu ensuite, l'emporte."""
    previous = ctx.local_scope, ctx.object_extensions
    ctx.object_extensions = {EXT_PANORAMA: True}
    for index, layer in enumerate(layers):
        ctx.local_scope = f"{ctx.context_id}/{PUSHED}/{index}"
        parse_objects(state, ctx, layer, shared=False)
    ctx.local_scope, ctx.object_extensions = previous
