"""Tests par propriétés des ensembles de pavés, comparés à une référence naïve (2 dimensions)."""

from __future__ import annotations

import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.model.boxes import BoxSet

SIDE = 7


@st.composite
def box_sets(draw: st.DrawFn) -> BoxSet:
    """Ensembles de pavés aléatoires (éventuellement chevauchants) dans [0, 7]²."""
    coords = st.tuples(st.integers(0, SIDE), st.integers(0, SIDE))
    raw = draw(st.lists(st.tuples(coords, coords), max_size=4))
    boxes = [tuple((min(a, b), max(a, b)) for a, b in box) for box in raw]
    return BoxSet.of(2, boxes)


def as_set(value: BoxSet) -> set[tuple[int, int]]:
    """Extension naïve."""
    return {
        point
        for box in value
        for point in itertools.product(*(range(start, end + 1) for start, end in box))
    }


def disjoint(value: BoxSet) -> bool:
    """Les pavés ne se chevauchent pas (la cardinalité est la somme des tailles)."""
    return value.cardinality == len(as_set(value))


@given(box_sets(), box_sets())
def test_operations_match_reference(a: BoxSet, b: BoxSet) -> None:
    """Opérations exactes et pavés toujours disjoints."""
    for result, expected in (
        (a.union(b), as_set(a) | as_set(b)),
        (a.intersection(b), as_set(a) & as_set(b)),
        (a.difference(b), as_set(a) - as_set(b)),
    ):
        assert as_set(result) == expected
        assert disjoint(result)
    assert a.issubset(b) == (as_set(a) <= as_set(b))
    assert a.same_as(b) == (as_set(a) == as_set(b))
    assert a.overlaps(b) == bool(as_set(a) & as_set(b))


@given(box_sets(), box_sets(), box_sets())
def test_algebra_laws(a: BoxSet, b: BoxSet, c: BoxSet) -> None:
    """Associativité, commutativité, distributivité (égalité ensembliste)."""
    assert a.union(b).union(c).same_as(a.union(b.union(c)))
    assert a.union(b).same_as(b.union(a))
    assert a.intersection(b).same_as(b.intersection(a))
    assert a.intersection(b.union(c)).same_as(a.intersection(b).union(a.intersection(c)))


@given(box_sets(), st.tuples(st.integers(0, SIDE), st.integers(0, SIDE)))
def test_point_membership(a: BoxSet, point: tuple[int, int]) -> None:
    """Appartenance d'un point."""
    assert a.contains_point(point) == (point in as_set(a))


def test_invalid_inputs() -> None:
    """Dimensions incohérentes ou pavé inversé refusés."""
    with pytest.raises(ValueError, match="pavé invalide"):
        BoxSet.of(2, [((0, 1),)])
    with pytest.raises(ValueError, match="pavé invalide"):
        BoxSet.of(1, [((2, 1),)])
    with pytest.raises(ValueError, match="dimensions différentes"):
        BoxSet(1).union(BoxSet(2))
    assert not BoxSet(2)
