"""Correspondance entre éléments d'origine et éléments relus dans la configuration convertie.

Un renderer adapte les noms aux règles du format cible : espaces et accents remplacés, longueur
bornée, suffixe numérique contre les doublons ; une access-list ASA ne nomme pas ses règles, le nom
d'origine est alors en remarque. La correspondance se fait donc sur une forme réduite du nom,
essais du plus sûr au moins sûr. Elle ne décide de rien d'autre : une règle mal appariée apparaît
modifiée, jamais identique, puisque son contenu est ensuite comparé.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from collections.abc import Callable, Sequence
from functools import lru_cache

from fwaudit.model.base import NirElement

#: En dessous, un début commun ne suffit pas à reconnaître un nom tronqué.
MIN_TRUNCATED = 12
_RESERVED = re.compile(r"[^a-z0-9]")
_SUFFIX = re.compile(r"\d+$")


@lru_cache(maxsize=65536)
def keys(name: str) -> tuple[str, ...]:
    """Formes réduites d'un nom : accents retirés, puis lettres accentuées supprimées."""
    folded = name.casefold()
    plain = unicodedata.normalize("NFKD", folded)
    found = (_RESERVED.sub("", plain), _RESERVED.sub("", folded))
    return tuple(dict.fromkeys(k for k in found if k)) or (folded,)


def _exact(source: str, target: str) -> bool:
    return source == target


def _truncated(source: str, target: str) -> bool:
    return len(target) >= MIN_TRUNCATED and source.startswith(target)


def _numbered(source: str, target: str) -> bool:
    short = _SUFFIX.sub("", target)
    return short != target and (source == short or _truncated(source, short))


STEPS: tuple[Callable[[str, str], bool], ...] = (_exact, _truncated, _numbered)


def labels(element: NirElement) -> tuple[str, ...]:
    """Noms sous lesquels un élément converti peut être reconnu : nom, puis première remarque."""
    comment = (element.comment or "").strip().split("\n")[0]
    return (element.name, comment) if comment else (element.name,)


def resolve_name(name: str, names: Sequence[str]) -> str | None:
    """Nom d'origine auquel correspond le nom converti ``name``, ``None`` si aucun."""
    for step in STEPS:
        for candidate in names:
            if any(step(s, t) for s in keys(candidate) for t in keys(name)):
                return candidate
    return None


def match[S: NirElement, T: NirElement](
    sources: Sequence[S], groups: Sequence[Sequence[T]]
) -> tuple[dict[str, list[T]], list[T]]:
    """Apparie les règles converties aux règles d'origine.

    Args:
        sources: règles d'origine, dans l'ordre.
        groups: règles converties, par base de règles : une cible à politique par interface écrit
            la même règle dans plusieurs bases, mais jamais deux fois dans la même.

    Returns:
        Les règles converties de chaque règle d'origine (par identifiant), et celles qui ne
        correspondent à aucune.
    """
    index: dict[str, list[S]] = defaultdict(list)
    for source in sources:
        for key in keys(source.name):
            index[key].append(source)
    found: dict[str, list[T]] = defaultdict(list)
    orphans: list[T] = []
    for group in groups:
        used: set[str] = set()
        rest = _match_exact(group, index, used, found)
        for target in rest:
            candidate = next((s for s in sources if s.id not in used and _similar(s, target)), None)
            if candidate is None:
                orphans.append(target)
            else:
                used.add(candidate.id)
                found[candidate.id].append(target)
    return found, orphans


def _match_exact[S: NirElement, T: NirElement](
    group: Sequence[T], index: dict[str, list[S]], used: set[str], found: dict[str, list[T]]
) -> list[T]:
    """Première passe, par nom réduit identique ; retourne les règles restantes."""
    rest: list[T] = []
    for target in group:
        candidates = (s for lb in labels(target) for k in keys(lb) for s in index.get(k, ()))
        source = next((s for s in candidates if s.id not in used), None)
        if source is None:
            rest.append(target)
        else:
            used.add(source.id)
            found[source.id].append(target)
    return rest


def _similar(source: NirElement, target: NirElement) -> bool:
    """Vrai pour un nom tronqué ou numéroté."""
    return any(resolve_name(label, (source.name,)) is not None for label in labels(target))
