"""Ensembles d'adresses IP normalisés.

Une :class:`AddressSet` réunit :

* deux ensembles d'intervalles exacts, IPv4 et IPv6, séparés (pas d'univers commun) ;
* des éléments **opaques** comparés par leur nom canonique : FQDN (jamais résolus, aucun appel
  réseau, C5) et masques génériques non contigus trop fragmentés pour être développés ;
* un drapeau ``is_any`` : l'ensemble couvre aussi tout élément opaque (objet « any »).

Sémantique des éléments opaques (prudente pour l'audit) : un FQDN n'est couvert que par le même
FQDN ou par « any » ; l'inclusion ne conclut jamais à tort qu'un ensemble en couvre un autre.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

from fwaudit.model.intervals import EMPTY, IntervalSet

IPV4_MAX = 2**32 - 1
IPV6_MAX = 2**128 - 1
IPV4_UNIVERSE = IntervalSet.single(0, IPV4_MAX)
IPV6_UNIVERSE = IntervalSet.single(0, IPV6_MAX)
# Au-delà, un masque générique non contigu reste opaque (développement trop coûteux).
MAX_WILDCARD_INTERVALS = 4096
IPV4_BITS = 32
MAX_LABEL_LENGTH = 63


@dataclass(frozen=True, slots=True)
class AddressSet:
    """Ensemble d'adresses IPv4, IPv6 et d'éléments opaques.

    Attributes:
        v4: adresses IPv4 (entiers).
        v6: adresses IPv6 (entiers).
        opaque: éléments non développables (``fqdn:…``, ``wildcard:…``).
        is_any: couvre tout, y compris les éléments opaques.
    """

    v4: IntervalSet = EMPTY
    v6: IntervalSet = EMPTY
    opaque: frozenset[str] = field(default_factory=frozenset)
    is_any: bool = False

    def __bool__(self) -> bool:
        """Vrai si l'ensemble n'est pas vide."""
        return bool(self.v4 or self.v6 or self.opaque or self.is_any)

    def union(self, other: AddressSet) -> AddressSet:
        """Réunion."""
        return AddressSet(
            self.v4 | other.v4,
            self.v6 | other.v6,
            self.opaque | other.opaque,
            self.is_any or other.is_any,
        )

    def intersection(self, other: AddressSet) -> AddressSet:
        """Intersection ; un élément opaque n'est commun que s'il figure des deux côtés."""
        if self.is_any:
            opaque = other.opaque
        elif other.is_any:
            opaque = self.opaque
        else:
            opaque = self.opaque & other.opaque
        return AddressSet(
            self.v4 & other.v4, self.v6 & other.v6, opaque, self.is_any and other.is_any
        )

    def difference(self, other: AddressSet) -> AddressSet:
        """Différence, exacte sur la partie IP.

        Retirer des éléments opaques nommés de « any » n'est pas représentable : le résultat perd
        alors la couverture des opaques (sous-approximation, documentée).
        """
        opaque = frozenset() if other.is_any else self.opaque - other.opaque
        is_any = self.is_any and not other.is_any and not other.opaque
        return AddressSet(self.v4 - other.v4, self.v6 - other.v6, opaque, is_any)

    def issubset(self, other: AddressSet) -> bool:
        """Inclusion prudente : vrai seulement si la couverture est certaine."""
        if not (self.v4 <= other.v4 and self.v6 <= other.v6):
            return False
        if other.is_any:
            return True
        return not self.is_any and self.opaque <= other.opaque

    def overlaps(self, other: AddressSet) -> bool:
        """Vrai si l'intersection n'est pas vide."""
        return bool(self.intersection(other))


def union_all(sets: Iterable[AddressSet]) -> AddressSet:
    """Réunion de nombreux ensembles, normalisée une seule fois."""
    parts = list(sets)
    return AddressSet(
        IntervalSet.of(interval for part in parts for interval in part.v4),
        IntervalSet.of(interval for part in parts for interval in part.v6),
        frozenset().union(*(part.opaque for part in parts)),
        any(part.is_any for part in parts),
    )


ANY = AddressSet(IPV4_UNIVERSE, IPV6_UNIVERSE, frozenset(), is_any=True)
NONE = AddressSet()


def _from_ip_interval(start: ipaddress.IPv4Address | ipaddress.IPv6Address, end: int) -> AddressSet:
    interval = IntervalSet.single(int(start), end)
    return (
        AddressSet(v4=interval)
        if isinstance(start, ipaddress.IPv4Address)
        else AddressSet(v6=interval)
    )


def from_host(text: str) -> AddressSet:
    """Adresse unique (IPv4 ou IPv6).

    Raises:
        ValueError: adresse invalide.
    """
    address = ipaddress.ip_address(text)
    return _from_ip_interval(address, int(address))


def from_network(text: str) -> AddressSet:
    """Réseau CIDR ; les bits d'hôte non nuls sont refusés (``strict``).

    Raises:
        ValueError: réseau invalide.
    """
    network = ipaddress.ip_network(text, strict=True)
    return _from_ip_interval(network.network_address, int(network.broadcast_address))


def from_range(first: str, last: str) -> AddressSet:
    """Plage ``first``-``last`` inclusive, de même famille.

    Raises:
        ValueError: adresses invalides, de familles différentes ou plage inversée.
    """
    start, end = ipaddress.ip_address(first), ipaddress.ip_address(last)
    if start.version != end.version or int(start) > int(end):
        raise ValueError(f"plage invalide : {first} - {last}")
    return _from_ip_interval(start, int(end))


def from_fqdn(name: str) -> AddressSet:
    """Nom de domaine, élément opaque (non résolu).

    Raises:
        ValueError: nom vide ou contenant des caractères interdits.
    """
    canonical = name.strip().rstrip(".").lower()
    labels = canonical.split(".")
    if not canonical or any(not label or len(label) > MAX_LABEL_LENGTH for label in labels):
        raise ValueError(f"FQDN invalide : {name!r}")
    if any(not (char.isalnum() or char in "-_*") for char in canonical.replace(".", "")):
        raise ValueError(f"FQDN invalide : {name!r}")
    return AddressSet(opaque=frozenset({f"fqdn:{canonical}"}))


def _wildcard_intervals(base: int, mask: int) -> list[tuple[int, int]] | None:
    """Développe ``base``/``mask`` générique (bits à 1 libres) en intervalles, si raisonnable."""
    low_run = 0
    while low_run < IPV4_BITS and mask >> low_run & 1:
        low_run += 1
    high_bits = [bit for bit in range(low_run, IPV4_BITS) if mask >> bit & 1]
    if 2 ** len(high_bits) > MAX_WILDCARD_INTERVALS:
        return None
    fixed = base & ~mask & IPV4_MAX
    block = (1 << low_run) - 1
    intervals = []
    for combination in range(2 ** len(high_bits)):
        start = fixed
        for index, bit in enumerate(high_bits):
            if combination >> index & 1:
                start |= 1 << bit
        intervals.append((start, start | block))
    return intervals


def from_wildcard(address: str, wildcard_mask: str) -> AddressSet:
    """Adresse IPv4 et masque générique Cisco (bits à 1 = libres), contigu ou non.

    Raises:
        ValueError: adresse ou masque invalide.
    """
    base = int(ipaddress.IPv4Address(address))
    mask = int(ipaddress.IPv4Address(wildcard_mask))
    intervals = _wildcard_intervals(base, mask)
    if intervals is None:
        canonical = f"{ipaddress.IPv4Address(base & ~mask & IPV4_MAX)}/{wildcard_mask}"
        return AddressSet(opaque=frozenset({f"wildcard:{canonical}"}))
    return AddressSet(v4=IntervalSet.of(intervals))
