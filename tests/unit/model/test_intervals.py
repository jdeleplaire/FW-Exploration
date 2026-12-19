"""Tests par propriétés des ensembles d'intervalles (ADR-0004 §4).

Chaque opération est comparée à une implémentation de référence naïve (``set`` Python) sur un
petit univers, et les lois de l'algèbre d'ensembles sont vérifiées.
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.model.intervals import EMPTY, IntervalSet

UNIVERSE_MAX = 63
UNIVERSE = IntervalSet.single(0, UNIVERSE_MAX)


@st.composite
def interval_sets(draw: st.DrawFn) -> IntervalSet:
    """Ensembles aléatoires sur l'univers [0, 63], construits depuis des intervalles quelconques."""
    pairs = draw(
        st.lists(st.tuples(st.integers(0, UNIVERSE_MAX), st.integers(0, UNIVERSE_MAX)), max_size=6)
    )
    return IntervalSet.of((min(a, b), max(a, b)) for a, b in pairs)


def as_set(value: IntervalSet) -> set[int]:
    """Extension naïve de l'ensemble."""
    return {n for start, end in value for n in range(start, end + 1)}


def is_canonical(value: IntervalSet) -> bool:
    """Intervalles triés, valides, disjoints et non adjacents."""
    items = value.intervals
    valid = all(start <= end for start, end in items)
    return valid and all(items[i][1] + 1 < items[i + 1][0] for i in range(len(items) - 1))


@given(interval_sets(), interval_sets())
def test_operations_match_reference(a: IntervalSet, b: IntervalSet) -> None:
    """Réunion, intersection, différence et inclusion coïncident avec ``set``."""
    for result, expected in (
        (a | b, as_set(a) | as_set(b)),
        (a & b, as_set(a) & as_set(b)),
        (a - b, as_set(a) - as_set(b)),
    ):
        assert as_set(result) == expected
        assert is_canonical(result)
    assert (a <= b) == (as_set(a) <= as_set(b))
    assert a.overlaps(b) == bool(as_set(a) & as_set(b))
    assert a.cardinality == len(as_set(a))


@given(interval_sets())
def test_canonical_form_and_membership(a: IntervalSet) -> None:
    """Forme canonique unique ; appartenance exacte."""
    assert is_canonical(a)
    assert IntervalSet.of(reversed(a.intervals)) == a
    extension = as_set(a)
    for value in range(-1, UNIVERSE_MAX + 2):
        assert (value in a) == (value in extension)


@given(interval_sets(), interval_sets(), interval_sets())
def test_algebra_laws(a: IntervalSet, b: IntervalSet, c: IntervalSet) -> None:
    """Associativité, commutativité, distributivité, absorption."""
    assert (a | b) | c == a | (b | c)
    assert (a & b) & c == a & (b & c)
    assert a | b == b | a
    assert a & b == b & a
    assert a & (b | c) == (a & b) | (a & c)
    assert a | (b & c) == (a | b) & (a | c)
    assert a | (a & b) == a
    assert a & (a | b) == a


@given(interval_sets(), interval_sets())
def test_de_morgan_and_complement(a: IntervalSet, b: IntervalSet) -> None:
    """Lois de De Morgan relativement à l'univers ; complément involutif."""
    assert (a | b).complement(UNIVERSE) == a.complement(UNIVERSE) & b.complement(UNIVERSE)
    assert (a & b).complement(UNIVERSE) == a.complement(UNIVERSE) | b.complement(UNIVERSE)
    assert a.complement(UNIVERSE).complement(UNIVERSE) == a
    assert a - b == a & b.complement(UNIVERSE)


def test_edge_cases() -> None:
    """Ensemble vide, singleton, adjacence, intervalle invalide, appartenance non entière."""
    assert not EMPTY
    assert IntervalSet.single(5) == IntervalSet.of([(5, 5)])
    assert IntervalSet.of([(0, 4), (5, 9)]).intervals == ((0, 9),)
    assert IntervalSet.of([(0, 9), (2, 3)]).intervals == ((0, 9),)
    assert "3" not in IntervalSet.single(3)
    assert list(IntervalSet.single(1, 2)) == [(1, 2)]
    with pytest.raises(ValueError, match="invalide"):
        IntervalSet.of([(3, 1)])
