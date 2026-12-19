"""Ensembles d'intervalles d'entiers : socle des opérations ensemblistes du NIR (ADR-0004 §4).

Un :class:`IntervalSet` est une suite triée d'intervalles fermés ``[début, fin]`` disjoints et non
adjacents (forme canonique) : deux ensembles égaux ont donc la même représentation, ce qui rend
l'égalité et le hachage triviaux. Toutes les opérations binaires sont des fusions linéaires sur
les représentations canoniques ; la construction depuis une liste quelconque coûte O(n log n).

Ces ensembles servent aux adresses IPv4 (univers ``[0, 2³²-1]``), IPv6 (``[0, 2¹²⁸-1]``) et aux
ports (``[0, 65535]``). Le complément exige un univers explicite : il n'existe pas d'univers
implicite, ce qui évite de confondre « tout IPv4 » et « tout IPv6 ».
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

Interval = tuple[int, int]


def _normalize(intervals: Iterable[Interval]) -> tuple[Interval, ...]:
    """Trie et fusionne des intervalles (chevauchants ou adjacents) en forme canonique.

    Raises:
        ValueError: intervalle dont le début dépasse la fin.
    """
    ordered = sorted(intervals)
    merged: list[Interval] = []
    for start, end in ordered:
        if start > end:
            raise ValueError(f"intervalle invalide : [{start}, {end}]")
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return tuple(merged)


@dataclass(frozen=True, slots=True)
class IntervalSet:
    """Ensemble d'entiers représenté par des intervalles fermés canoniques.

    Attributes:
        intervals: intervalles triés, disjoints et non adjacents.
    """

    intervals: tuple[Interval, ...] = ()

    @classmethod
    def of(cls, intervals: Iterable[Interval]) -> IntervalSet:
        """Construit un ensemble depuis des intervalles quelconques (normalisés)."""
        return cls(_normalize(intervals))

    @classmethod
    def single(cls, start: int, end: int | None = None) -> IntervalSet:
        """Ensemble ``[start, end]`` (ou le singleton ``{start}``)."""
        return cls.of([(start, start if end is None else end)])

    def __iter__(self) -> Iterator[Interval]:
        """Parcourt les intervalles canoniques."""
        return iter(self.intervals)

    def __bool__(self) -> bool:
        """Vrai si l'ensemble n'est pas vide."""
        return bool(self.intervals)

    @property
    def cardinality(self) -> int:
        """Nombre d'entiers contenus (peut dépasser ``sys.maxsize`` en IPv6 : pas de ``len``)."""
        return sum(end - start + 1 for start, end in self.intervals)

    def __contains__(self, value: object) -> bool:
        """Appartenance d'un entier, par recherche dichotomique."""
        if not isinstance(value, int):
            return False
        low, high = 0, len(self.intervals)
        while low < high:
            middle = (low + high) // 2
            start, end = self.intervals[middle]
            if value < start:
                high = middle
            elif value > end:
                low = middle + 1
            else:
                return True
        return False

    def union(self, other: IntervalSet) -> IntervalSet:
        """Réunion."""
        return IntervalSet(_normalize((*self.intervals, *other.intervals)))

    def intersection(self, other: IntervalSet) -> IntervalSet:
        """Intersection, par balayage simultané des deux listes."""
        result: list[Interval] = []
        left, right = self.intervals, other.intervals
        i = j = 0
        while i < len(left) and j < len(right):
            start = max(left[i][0], right[j][0])
            end = min(left[i][1], right[j][1])
            if start <= end:
                result.append((start, end))
            if left[i][1] < right[j][1]:
                i += 1
            else:
                j += 1
        return IntervalSet(tuple(result))

    def difference(self, other: IntervalSet) -> IntervalSet:
        """Différence ``self - other``."""
        result: list[Interval] = []
        cuts = other.intervals
        j = 0
        for start, end in self.intervals:
            current = start
            while j < len(cuts) and cuts[j][1] < current:
                j += 1
            k = j
            while k < len(cuts) and cuts[k][0] <= end:
                if cuts[k][0] > current:
                    result.append((current, cuts[k][0] - 1))
                current = max(current, cuts[k][1] + 1)
                k += 1
            if current <= end:
                result.append((current, end))
        return IntervalSet(tuple(result))

    def complement(self, universe: IntervalSet) -> IntervalSet:
        """Complément relatif à ``universe``."""
        return universe.difference(self)

    def issubset(self, other: IntervalSet) -> bool:
        """Inclusion (au sens large) : ``self ⊆ other``."""
        return not self.difference(other)

    def overlaps(self, other: IntervalSet) -> bool:
        """Vrai si l'intersection n'est pas vide."""
        return bool(self.intersection(other))

    def __or__(self, other: IntervalSet) -> IntervalSet:
        """Opérateur de réunion."""
        return self.union(other)

    def __and__(self, other: IntervalSet) -> IntervalSet:
        """Opérateur d'intersection."""
        return self.intersection(other)

    def __sub__(self, other: IntervalSet) -> IntervalSet:
        """Opérateur de différence."""
        return self.difference(other)

    def __le__(self, other: IntervalSet) -> bool:
        """Opérateur d'inclusion."""
        return self.issubset(other)


EMPTY = IntervalSet()
