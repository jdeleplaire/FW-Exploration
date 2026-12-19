"""Objets du NIR : réseau, adresses, services, applications, identités (ADR-0004 §5-6)."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import StrEnum
from typing import Literal, Self

from pydantic import Field, model_validator

from fwaudit.model import addresses, services
from fwaudit.model.base import ElementId, NirElement, NirModel
from fwaudit.model.intervals import Interval

AnyRef = Literal["any"]
RefList = tuple[ElementId, ...] | AnyRef
"""Liste de références non vide, ou « any » explicite (jamais de liste vide ambiguë)."""


def check_ref_list(value: RefList, label: str) -> None:
    """Refuse une liste de références vide (« any » doit être explicite).

    Raises:
        ValueError: liste vide.
    """
    if value != "any" and not value:
        raise ValueError(f"{label} : liste vide interdite, utiliser « any »")


class Interface(NirElement):
    """Interface réseau.

    Attributes:
        addresses: adresses de l'interface en notation ``adresse/préfixe``.
        enabled: interface active.
        zone_id: zone de rattachement, le cas échéant.
    """

    addresses: tuple[str, ...] = ()
    enabled: bool = True
    zone_id: ElementId | None = None

    @model_validator(mode="after")
    def _check_addresses(self) -> Self:
        for value in self.addresses:
            ipaddress.ip_interface(value)
        return self


class Zone(NirElement):
    """Zone de sécurité.

    Attributes:
        interface_ids: interfaces membres.
    """

    interface_ids: tuple[ElementId, ...] = ()


class AddressKind(StrEnum):
    """Nature d'un objet adresse."""

    HOST = "host"
    NETWORK = "network"
    RANGE = "range"
    FQDN = "fqdn"
    WILDCARD = "wildcard"
    ANY = "any"


class AddressObject(NirElement):
    """Objet adresse.

    Attributes:
        kind: nature de l'objet.
        value: adresse, réseau CIDR, début de plage, FQDN ou adresse de base du masque générique.
        value_end: fin de plage (``range``) ou masque générique (``wildcard``).
    """

    kind: AddressKind
    value: str | None = None
    value_end: str | None = None

    @model_validator(mode="after")
    def _check_value(self) -> Self:
        self.to_set()
        return self

    def to_set(self) -> addresses.AddressSet:
        """Ensemble d'adresses couvert par l'objet.

        Raises:
            ValueError: valeurs absentes, superflues ou invalides pour la nature de l'objet.
        """
        needs_end = self.kind in {AddressKind.RANGE, AddressKind.WILDCARD}
        if self.kind == AddressKind.ANY:
            if self.value is not None or self.value_end is not None:
                raise ValueError("un objet « any » ne porte pas de valeur")
            return addresses.ANY
        if self.value is None or (self.value_end is None) == needs_end:
            raise ValueError(f"valeurs incohérentes pour un objet {self.kind.value}")
        builders = {
            AddressKind.HOST: lambda: addresses.from_host(str(self.value)),
            AddressKind.NETWORK: lambda: addresses.from_network(str(self.value)),
            AddressKind.FQDN: lambda: addresses.from_fqdn(str(self.value)),
            AddressKind.RANGE: lambda: addresses.from_range(str(self.value), str(self.value_end)),
            AddressKind.WILDCARD: lambda: addresses.from_wildcard(
                str(self.value), str(self.value_end)
            ),
        }
        return builders[self.kind]()


class AddressGroup(NirElement):
    """Groupe d'adresses, statique (membres) ou dynamique (filtre conservé, non résolu).

    Attributes:
        member_ids: membres (objets ou groupes d'adresses).
        dynamic_filter: définition d'origine d'un groupe dynamique.
    """

    member_ids: tuple[ElementId, ...] = ()
    dynamic_filter: str | None = None

    @model_validator(mode="after")
    def _check_kind(self) -> Self:
        if self.dynamic_filter is not None and self.member_ids:
            raise ValueError("un groupe dynamique ne liste pas de membres")
        return self


class PortRange(NirModel):
    """Plage de ports inclusive.

    Attributes:
        start: premier port.
        end: dernier port.
    """

    start: int = Field(ge=0, le=services.MAX_PORT)
    end: int = Field(ge=0, le=services.MAX_PORT)

    @model_validator(mode="after")
    def _check_order(self) -> Self:
        if self.start > self.end:
            raise ValueError(f"plage de ports inversée : {self.start}-{self.end}")
        return self


class ServiceObject(NirElement):
    """Objet service : protocole et, selon le cas, ports ou type et code ICMP.

    Attributes:
        protocol: numéro de protocole IANA.
        source_ports: plages de ports source (vide : tous).
        destination_ports: plages de ports destination (vide : tous).
        icmp_type: type ICMP (vide : tous).
        icmp_code: code ICMP (vide : tous).
    """

    protocol: int = Field(ge=0, le=services.MAX_PROTOCOL)
    source_ports: tuple[PortRange, ...] = ()
    destination_ports: tuple[PortRange, ...] = ()
    icmp_type: int | None = Field(default=None, ge=0, le=services.MAX_ICMP)
    icmp_code: int | None = Field(default=None, ge=0, le=services.MAX_ICMP)

    @model_validator(mode="after")
    def _check_fields(self) -> Self:
        has_ports = bool(self.source_ports or self.destination_ports)
        has_icmp = self.icmp_type is not None or self.icmp_code is not None
        if has_ports and self.protocol not in services.PORT_PROTOCOLS:
            raise ValueError(f"le protocole {self.protocol} n'a pas de ports")
        if has_icmp and self.protocol not in services.ICMP_PROTOCOLS:
            raise ValueError(f"le protocole {self.protocol} n'est pas ICMP")
        self.to_set()
        return self

    def to_set(self) -> services.ServiceSet:
        """Ensemble de services couvert par l'objet."""
        if self.protocol in services.ICMP_PROTOCOLS:
            return services.icmp_service(self.protocol, self.icmp_type, self.icmp_code)
        if self.protocol not in services.PORT_PROTOCOLS:
            return services.protocol_service(self.protocol)
        sources: list[Interval | None] = [(r.start, r.end) for r in self.source_ports] or [None]
        destinations: list[Interval | None] = [
            (r.start, r.end) for r in self.destination_ports
        ] or [None]
        result = services.NO_SERVICE
        for source in sources:
            for destination in destinations:
                part = services.ports_service(self.protocol, destination, source)
                result = result.union(part)
        return result


class ServiceGroup(NirElement):
    """Groupe de services.

    Attributes:
        member_ids: membres (objets ou groupes de services).
    """

    member_ids: tuple[ElementId, ...] = ()


class Application(NirElement):
    """Application reconnue par le constructeur (identification applicative).

    Attributes:
        vendor_app_id: identifiant de l'application chez le constructeur.
        service_ids: services par défaut **déclarés** par la configuration ; jamais inventés.
    """

    vendor_app_id: str
    service_ids: tuple[ElementId, ...] = ()


class Schedule(NirElement):
    """Plage horaire, conservée telle que définie.

    Attributes:
        start: début (horodatage avec fuseau) pour une plage ponctuelle.
        end: fin pour une plage ponctuelle.
        recurrence: définition récurrente d'origine (jours, heures).
    """

    start: datetime | None = None
    end: datetime | None = None
    recurrence: str | None = None


class UserGroup(NirElement):
    """Groupe d'utilisateurs ou d'identités.

    Attributes:
        identity_source: source d'identité (annuaire, portail…), nom d'origine.
        members: noms des membres tels que configurés.
    """

    identity_source: str | None = None
    members: tuple[str, ...] = ()


class SecurityProfileRef(NirElement):
    """Référence opaque vers un profil de sécurité (antivirus, IPS, filtrage…).

    Attributes:
        profile_type: type de profil chez le constructeur.
    """

    profile_type: str


class SecretRef(NirModel):
    """Secret remplacé à l'import par une référence non réversible (ADR-0004 §6).

    Attributes:
        secret_type: nature du secret (``psk``, ``password_hash``, ``snmp_community``…).
        fingerprint: empreinte tronquée, non réversible, pour détecter un changement.
        location: emplacement du secret dans la configuration d'origine.
        encrypted_value: valeur chiffrée par la clé maîtresse, seulement si l'option est activée.
    """

    secret_type: str
    fingerprint: str = Field(pattern=r"^[0-9a-f]{16}$")
    location: str
    encrypted_value: str | None = None
