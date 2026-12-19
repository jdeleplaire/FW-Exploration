"""Tests des ensembles de services (normalisation, constructeurs, algèbre)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.model.services import (
    ANY_SERVICE,
    NO_SERVICE,
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    ServiceSet,
    icmp_service,
    ports_service,
    protocol_service,
)


def test_normalisation_equivalences() -> None:
    """« tout TCP » = TCP tous ports ; ICMP type sans code = tous les codes du type."""
    assert protocol_service(PROTO_TCP).same_as(ports_service(PROTO_TCP))
    assert icmp_service(PROTO_ICMP).same_as(protocol_service(PROTO_ICMP))
    echo = icmp_service(PROTO_ICMP, 8)
    assert icmp_service(PROTO_ICMP, 8, 0).issubset(echo)
    assert not echo.issubset(icmp_service(PROTO_ICMP, 8, 0))
    https = ports_service(PROTO_TCP, (443, 443))
    web = ports_service(PROTO_TCP, (80, 80)).union(https)
    assert https.issubset(web)
    assert web.issubset(ANY_SERVICE)
    assert not web.overlaps(ports_service(PROTO_UDP, (443, 443)))
    assert web.intersection(https).same_as(https)
    assert web.difference(https).same_as(ports_service(PROTO_TCP, (80, 80)))
    assert not NO_SERVICE
    assert bool(https)


@pytest.mark.parametrize(
    "call",
    [
        lambda: ports_service(PROTO_ICMP),
        lambda: ports_service(PROTO_TCP, (0, 70000)),
        lambda: ports_service(PROTO_TCP, (443, 80)),
        lambda: icmp_service(PROTO_TCP),
        lambda: icmp_service(PROTO_ICMP, None, 0),
        lambda: icmp_service(PROTO_ICMP, 300),
        lambda: icmp_service(PROTO_ICMP, 3, 300),
        lambda: protocol_service(256),
    ],
)
def test_invalid_values(call: object) -> None:
    """Valeurs hors domaine ou incohérentes refusées."""
    assert callable(call)
    with pytest.raises(ValueError):
        call()


def _union(parts: list[ServiceSet]) -> ServiceSet:
    result = ServiceSet()
    for part in parts:
        result = result.union(part)
    return result


port_ranges = st.tuples(st.integers(0, 20), st.integers(0, 20)).map(lambda p: (min(p), max(p)))
services = st.lists(
    st.builds(ports_service, st.sampled_from([PROTO_TCP, PROTO_UDP]), port_ranges), max_size=4
).map(_union)


@given(services, services)
def test_laws(a: ServiceSet, b: ServiceSet) -> None:
    """Inclusion cohérente avec la différence ; complément relatif à « any »."""
    assert a.issubset(b) == (not a.difference(b))
    assert a.union(b).same_as(b.union(a))
    complement = ANY_SERVICE.difference(a)
    assert not complement.overlaps(a)
    assert complement.union(a).same_as(ANY_SERVICE)
