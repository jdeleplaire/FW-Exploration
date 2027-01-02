"""Niveaux de configuration d'une console centrale : device groups, templates et piles.

Un niveau dit de quels autres il hérite et quels contextes il concerne. Ses règles et objets restent
dans les contextes, avec leur provenance (:class:`~fwaudit.model.base.Origin`).
"""

from __future__ import annotations

from fwaudit.model.base import ElementId, NirModel, OriginLevel


class ScopeRef(NirModel):
    """Désignation d'un niveau.

    Attributes:
        level: nature du niveau.
        name: nom ; ``None`` pour le niveau partagé.
    """

    level: OriginLevel
    name: str | None = None


class ConfigScope(NirModel):
    """Niveau de configuration et contextes concernés.

    Attributes:
        ref: désignation.
        inherits: niveaux hérités, du plus proche au plus lointain.
        assigned: contextes rattachés directement à ce niveau.
        contexts: contextes concernés, descendants compris, dans l'ordre du document.
    """

    ref: ScopeRef
    inherits: tuple[ScopeRef, ...] = ()
    assigned: tuple[ElementId, ...] = ()
    contexts: tuple[ElementId, ...] = ()
