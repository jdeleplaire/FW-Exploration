"""Ensembles de pavés multidimensionnels : algèbre exacte des services (ADR-0004 §4).

Un service se décrit par plusieurs dimensions indépendantes (protocole, ports source, ports
destination, type et code ICMP). Un ensemble de services est donc une **réunion de pavés**
(produits cartésiens d'intervalles). Les opérations sont exactes :

* la différence de deux pavés se découpe en au plus ``2 x d`` pavés disjoints ;
* la réunion est maintenue **disjointe** (on n'ajoute que la partie non couverte) ;
* l'inclusion se teste par différence vide ; l'égalité par double inclusion.

La représentation n'est pas canonique (plusieurs découpages décrivent le même ensemble) :
l'égalité passe donc par :meth:`BoxSet.same_as`, jamais par la comparaison des pavés.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from fwaudit.model.intervals import Interval

Box = tuple[Interval, ...]


def _box_intersection(left: Box, right: Box) -> Box | None:
    """Intersection de deux pavés (``None`` si vide)."""
    result: list[Interval] = []
    for (l_start, l_end), (r_start, r_end) in zip(left, right, strict=True):
        start, end = max(l_start, r_start), min(l_end, r_end)
        if start > end:
            return None
        result.append((start, end))
    return tuple(result)


def _box_difference(box: Box, cut: Box) -> list[Box]:
    """Découpe ``box - cut`` en pavés disjoints (au plus deux par dimension)."""
    common = _box_intersection(box, cut)
    if common is None:
        return [box]
    pieces: list[Box] = []
    remaining = list(box)
    for dim, ((start, end), (c_start, c_end)) in enumerate(zip(box, common, strict=True)):
        if start < c_start:
            pieces.append((*remaining[:dim], (start, c_start - 1), *remaining[dim + 1 :]))
        if c_end < end:
            pieces.append((*remaining[:dim], (c_end + 1, end), *remaining[dim + 1 :]))
        remaining[dim] = (c_start, c_end)
    return pieces


def _box_size(box: Box) -> int:
    """Nombre de points d'un pavé."""
    size = 1
    for start, end in box:
        size *= end - start + 1
    return size


@dataclass(frozen=True, slots=True)
class BoxSet:
    """Réunion disjointe de pavés de même dimension.

    Attributes:
        dimensions: nombre de dimensions des pavés.
        boxes: pavés deux à deux disjoints.
    """

    dimensions: int
    boxes: tuple[Box, ...] = ()

    @classmethod
    def of(cls, dimensions: int, boxes: Iterable[Box]) -> BoxSet:
        """Construit un ensemble depuis des pavés quelconques (éventuellement chevauchants).

        Raises:
            ValueError: pavé de mauvaise dimension ou intervalle invalide.
        """
        result = cls(dimensions)
        for box in boxes:
            if len(box) != dimensions or any(start > end for start, end in box):
                raise ValueError(f"pavé invalide pour {dimensions} dimensions : {box}")
            result = result.union(cls(dimensions, (box,)))
        return result

    def __iter__(self) -> Iterator[Box]:
        """Parcourt les pavés disjoints."""
        return iter(self.boxes)

    def __bool__(self) -> bool:
        """Vrai si l'ensemble n'est pas vide."""
        return bool(self.boxes)

    @property
    def cardinality(self) -> int:
        """Nombre de points (pavés disjoints : somme des tailles)."""
        return sum(_box_size(box) for box in self.boxes)

    def _check(self, other: BoxSet) -> None:
        if other.dimensions != self.dimensions:
            raise ValueError("ensembles de pavés de dimensions différentes")

    def difference(self, other: BoxSet) -> BoxSet:
        """Différence ``self - other`` (pavés disjoints)."""
        self._check(other)
        pieces = list(self.boxes)
        for cut in other.boxes:
            pieces = [part for box in pieces for part in _box_difference(box, cut)]
            if not pieces:
                break
        return BoxSet(self.dimensions, tuple(pieces))

    def union(self, other: BoxSet) -> BoxSet:
        """Réunion : on n'ajoute que la partie de ``other`` non déjà couverte."""
        self._check(other)
        added = other.difference(self)
        return BoxSet(self.dimensions, self.boxes + added.boxes)

    def intersection(self, other: BoxSet) -> BoxSet:
        """Intersection (les intersections de pavés disjoints restent disjointes)."""
        self._check(other)
        pieces = [
            common
            for left in self.boxes
            for right in other.boxes
            if (common := _box_intersection(left, right)) is not None
        ]
        return BoxSet(self.dimensions, tuple(pieces))

    def issubset(self, other: BoxSet) -> bool:
        """Inclusion : ``self ⊆ other``."""
        return not self.difference(other)

    def same_as(self, other: BoxSet) -> bool:
        """Égalité ensembliste (indépendante du découpage)."""
        return self.issubset(other) and other.issubset(self)

    def overlaps(self, other: BoxSet) -> bool:
        """Vrai si l'intersection n'est pas vide."""
        return bool(self.intersection(other))

    def contains_point(self, point: tuple[int, ...]) -> bool:
        """Appartenance d'un point."""
        return any(
            all(start <= value <= end for value, (start, end) in zip(point, box, strict=True))
            for box in self.boxes
        )
