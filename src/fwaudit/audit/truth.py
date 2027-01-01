"""Logique à trois valeurs (Kleene) : vrai, faux, indéterminé (``None``).

Une conclusion ne dépend d'une inconnue que si celle-ci pourrait la changer : « faux et inconnu »
est faux, « vrai et inconnu » est inconnu.
"""

from __future__ import annotations

from collections.abc import Iterable

Truth = bool | None


def every(values: Iterable[Truth]) -> Truth:
    """Conjonction : faux dès qu'une valeur est fausse, sinon indéterminé s'il y a un doute."""
    result: Truth = True
    for value in values:
        if value is False:
            return False
        if value is None:
            result = None
    return result


def some(values: Iterable[Truth]) -> Truth:
    """Disjonction : vrai dès qu'une valeur est vraie, sinon indéterminé s'il y a un doute."""
    result: Truth = False
    for value in values:
        if value is True:
            return True
        if value is None:
            result = None
    return result


def negate(value: Truth) -> Truth:
    """Négation ; un doute reste un doute."""
    return None if value is None else not value
