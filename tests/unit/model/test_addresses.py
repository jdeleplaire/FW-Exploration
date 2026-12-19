"""Tests des ensembles d'adresses (plages de documentation RFC 5737 / RFC 3849 uniquement)."""

from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fwaudit.model.addresses import (
    ANY,
    IPV4_UNIVERSE,
    NONE,
    AddressSet,
    from_fqdn,
    from_host,
    from_network,
    from_range,
    from_wildcard,
)
from fwaudit.model.intervals import IntervalSet

BASE = int(ipaddress.IPv4Address("192.0.2.0"))


def mask(value: int) -> str:
    """Masque générique en notation pointée, calculé (un masque n'est pas une adresse)."""
    return str(ipaddress.IPv4Address(value))


def test_constructors() -> None:
    """Hôte, réseau, plage, IPv6 et FQDN donnent les intervalles attendus."""
    assert from_host("192.0.2.1").v4 == IntervalSet.single(BASE + 1)
    assert from_network("192.0.2.0/24").v4 == IntervalSet.single(BASE, BASE + 255)
    assert from_range("192.0.2.10", "192.0.2.20").v4 == IntervalSet.single(BASE + 10, BASE + 20)
    v6 = from_network("2001:db8::/32").v6
    assert v6.cardinality == 2**96
    assert from_fqdn("WWW.Example.com.").opaque == frozenset({"fqdn:www.example.com"})


@pytest.mark.parametrize(
    "call",
    [
        lambda: from_network("192.0.2.1/24"),
        lambda: from_range("192.0.2.20", "192.0.2.10"),
        lambda: from_range("192.0.2.1", "2001:db8::1"),
        lambda: from_host("192.0.2.256"),
        lambda: from_fqdn(""),
        lambda: from_fqdn("bad..example.com"),
        lambda: from_fqdn("bad name.example.com"),
        lambda: from_fqdn("a" * 64 + ".example.com"),
    ],
)
def test_invalid_values(call: object) -> None:
    """Valeurs invalides refusées explicitement."""
    assert callable(call)
    with pytest.raises(ValueError):
        call()


def test_wildcard_contiguous_and_not() -> None:
    """Masque générique contigu = réseau ; non contigu développé ; trop fragmenté = opaque."""
    assert from_wildcard("192.0.2.0", mask(0xFF)).v4 == from_network("192.0.2.0/24").v4
    sparse = from_wildcard("192.0.2.0", mask(0b101))  # bits 0 et 2 libres
    assert sparse.v4 == IntervalSet.of([(BASE, BASE + 1), (BASE + 4, BASE + 5)])
    opaque = from_wildcard("192.0.2.0", "255.255.0.255")
    assert not opaque.v4
    assert opaque.opaque == frozenset({f"wildcard:{mask(BASE & 0x0000FF00)}/255.255.0.255"})


def test_any_and_opaque_semantics() -> None:
    """« any » couvre les FQDN ; un FQDN n'est couvert que par lui-même ou « any »."""
    fqdn = from_fqdn("app.example.org")
    assert fqdn.issubset(ANY)
    assert not ANY.issubset(fqdn)
    assert not fqdn.issubset(from_network("192.0.2.0/24"))
    assert fqdn.issubset(fqdn.union(from_host("192.0.2.1")))
    assert ANY.intersection(fqdn) == fqdn
    assert fqdn.intersection(ANY) == fqdn
    assert not ANY.issubset(AddressSet(IPV4_UNIVERSE, ANY.v6))
    assert not NONE
    assert bool(fqdn)
    assert not ANY.difference(fqdn).is_any
    assert ANY.difference(from_host("192.0.2.1")).is_any
    assert not fqdn.difference(ANY)
    assert fqdn.overlaps(ANY)


hosts = st.integers(0, 255).map(lambda n: from_host(str(ipaddress.IPv4Address(BASE + n))))
names = st.sampled_from(["a.example.com", "b.example.net"]).map(from_fqdn)
address_sets = st.lists(st.one_of(hosts, names), max_size=5).map(
    lambda parts: AddressSet() if not parts else _union(parts)
)


def _union(parts: list[AddressSet]) -> AddressSet:
    result = AddressSet()
    for part in parts:
        result = result.union(part)
    return result


@given(address_sets, address_sets)
def test_subset_consistent_with_operations(a: AddressSet, b: AddressSet) -> None:
    """Sans « any », l'inclusion équivaut à une différence vide et à ``a ∩ b == a``."""
    assert a.issubset(b) == (not a.difference(b))
    assert a.issubset(b) == (a.intersection(b) == a)
    assert a.issubset(a.union(b))
