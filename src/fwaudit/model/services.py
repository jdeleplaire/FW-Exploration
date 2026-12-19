"""Ensembles de services normalisés (ADR-0004 §4).

Un service est un point de l'espace à quatre dimensions :

======  ==========================  ==========================================
Indice  Dimension                   Domaine
======  ==========================  ==========================================
0       protocole IP (numéro IANA)  0-255
1       port source                 0-65535
2       port destination            0-65535
3       ICMP ``type x 256 + code``  0-65535
======  ==========================  ==========================================

Convention de normalisation : pour un protocole sans ports (tout sauf TCP, UDP, SCTP), les
dimensions de ports couvrent tout leur domaine ; pour un protocole autre qu'ICMP/ICMPv6, la
dimension ICMP couvre tout son domaine. Deux descriptions équivalentes d'un même service ont donc
la même extension, et l'algèbre exacte des pavés (:mod:`fwaudit.model.boxes`) s'applique.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from fwaudit.model.boxes import Box, BoxSet
from fwaudit.model.intervals import Interval

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58
PROTO_SCTP = 132
PORT_PROTOCOLS = frozenset({PROTO_TCP, PROTO_UDP, PROTO_SCTP})
ICMP_PROTOCOLS = frozenset({PROTO_ICMP, PROTO_ICMPV6})
MAX_PROTOCOL = 255
MAX_PORT = 65535
MAX_ICMP = 255
ALL_PROTOCOLS: Interval = (0, MAX_PROTOCOL)
ALL_PORTS: Interval = (0, MAX_PORT)
ALL_ICMP: Interval = (0, MAX_ICMP * 256 + MAX_ICMP)
DIMENSIONS = 4


def _check(value: int, maximum: int, label: str) -> None:
    if not 0 <= value <= maximum:
        raise ValueError(f"{label} hors domaine : {value}")


def _port_range(ports: Interval | None) -> Interval:
    if ports is None:
        return ALL_PORTS
    start, end = ports
    _check(start, MAX_PORT, "port")
    _check(end, MAX_PORT, "port")
    if start > end:
        raise ValueError(f"plage de ports inversée : {start}-{end}")
    return ports


@dataclass(frozen=True, slots=True)
class ServiceSet:
    """Ensemble de services (réunion de pavés à quatre dimensions).

    Attributes:
        boxes: ensemble de pavés sous-jacent.
    """

    boxes: BoxSet = field(default_factory=lambda: BoxSet(DIMENSIONS))

    @classmethod
    def from_boxes(cls, boxes: Iterable[Box]) -> ServiceSet:
        """Construit un ensemble depuis des pavés déjà normalisés."""
        return cls(BoxSet.of(DIMENSIONS, boxes))

    def __bool__(self) -> bool:
        """Vrai si l'ensemble n'est pas vide."""
        return bool(self.boxes)

    def union(self, other: ServiceSet) -> ServiceSet:
        """Réunion."""
        return ServiceSet(self.boxes.union(other.boxes))

    def intersection(self, other: ServiceSet) -> ServiceSet:
        """Intersection."""
        return ServiceSet(self.boxes.intersection(other.boxes))

    def difference(self, other: ServiceSet) -> ServiceSet:
        """Différence."""
        return ServiceSet(self.boxes.difference(other.boxes))

    def issubset(self, other: ServiceSet) -> bool:
        """Inclusion."""
        return self.boxes.issubset(other.boxes)

    def same_as(self, other: ServiceSet) -> bool:
        """Égalité ensembliste."""
        return self.boxes.same_as(other.boxes)

    def overlaps(self, other: ServiceSet) -> bool:
        """Vrai si l'intersection n'est pas vide."""
        return self.boxes.overlaps(other.boxes)


def ports_service(
    protocol: int, destination: Interval | None = None, source: Interval | None = None
) -> ServiceSet:
    """Service TCP, UDP ou SCTP restreint par plages de ports (``None`` : tous les ports).

    Raises:
        ValueError: protocole sans ports ou port hors domaine.
    """
    if protocol not in PORT_PROTOCOLS:
        raise ValueError(f"le protocole {protocol} n'a pas de ports")
    box: Box = ((protocol, protocol), _port_range(source), _port_range(destination), ALL_ICMP)
    return ServiceSet.from_boxes([box])


def icmp_service(
    protocol: int, icmp_type: int | None = None, code: int | None = None
) -> ServiceSet:
    """Service ICMP ou ICMPv6 restreint par type et code (``None`` : tous).

    Raises:
        ValueError: protocole non ICMP, code sans type ou valeur hors domaine.
    """
    if protocol not in ICMP_PROTOCOLS:
        raise ValueError(f"le protocole {protocol} n'est pas ICMP")
    if icmp_type is None:
        if code is not None:
            raise ValueError("code ICMP sans type")
        icmp: Interval = ALL_ICMP
    else:
        _check(icmp_type, MAX_ICMP, "type ICMP")
        if code is None:
            icmp = (icmp_type * 256, icmp_type * 256 + MAX_ICMP)
        else:
            _check(code, MAX_ICMP, "code ICMP")
            icmp = (icmp_type * 256 + code, icmp_type * 256 + code)
    box: Box = ((protocol, protocol), ALL_PORTS, ALL_PORTS, icmp)
    return ServiceSet.from_boxes([box])


def protocol_service(protocol: int) -> ServiceSet:
    """Tout le trafic d'un protocole IP, quels que soient ports et types ICMP.

    Raises:
        ValueError: numéro de protocole hors domaine.
    """
    _check(protocol, MAX_PROTOCOL, "protocole")
    return ServiceSet.from_boxes([((protocol, protocol), ALL_PORTS, ALL_PORTS, ALL_ICMP)])


ANY_SERVICE = ServiceSet.from_boxes([(ALL_PROTOCOLS, ALL_PORTS, ALL_PORTS, ALL_ICMP)])
NO_SERVICE = ServiceSet()
