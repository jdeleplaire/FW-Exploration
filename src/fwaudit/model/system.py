"""Système d'un équipement : sections de configuration, haute disponibilité, VPN, routage.

Une :class:`ConfigSection` conserve **toutes** les valeurs d'une partie connue de la configuration.
Les éléments typés (haute disponibilité, VPN, routage dynamique) en sont la synthèse neutre, sur
laquelle portent l'audit et l'interface.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from fwaudit.model.base import ConfiguredElement, ElementId, NirElement


class ConfigSection(ConfiguredElement):
    """Partie connue de la configuration, conservée valeur par valeur.

    Attributes:
        section: nature de la section (``deviceconfig/system``, ``network/ike``…).
    """

    section: str


class HighAvailability(NirElement):
    """Haute disponibilité.

    Attributes:
        enabled: haute disponibilité active.
        mode: mode déclaré (``active-passive``, ``active-active``).
        group_id: identifiant du groupe.
        peer_address: adresse du pair.
        encrypted: chiffrement du lien de contrôle ; ``None`` si non déclaré.
    """

    enabled: bool
    mode: str | None = None
    group_id: str | None = None
    peer_address: str | None = None
    encrypted: bool | None = None


class CryptoProtocol(StrEnum):
    """Usage d'un profil cryptographique."""

    IKE = "ike"
    IPSEC = "ipsec"


class CryptoProfile(NirElement):
    """Profil cryptographique IKE ou IPsec.

    Attributes:
        protocol: usage.
        encryption: algorithmes de chiffrement, dans l'ordre de préférence.
        authentication: algorithmes d'authentification.
        dh_groups: groupes Diffie-Hellman.
        lifetime_seconds: durée de vie des clés, si elle est déclarée.
    """

    protocol: CryptoProtocol
    encryption: tuple[str, ...] = ()
    authentication: tuple[str, ...] = ()
    dh_groups: tuple[str, ...] = ()
    lifetime_seconds: int | None = Field(default=None, ge=0)


class IkeGateway(NirElement):
    """Passerelle IKE.

    Attributes:
        version: version IKE déclarée (``ikev1``, ``ikev2``, ``ikev2-preferred``).
        enabled: passerelle active.
        peer: adresse du pair, ou ``dynamic``.
        local_interface: interface locale.
        authentication: méthode d'authentification (``pre-shared-key``, ``certificate``).
        crypto_profile_ids: profils cryptographiques IKE.
    """

    version: str | None = None
    enabled: bool = True
    peer: str | None = None
    local_interface: str | None = None
    authentication: str | None = None
    crypto_profile_ids: tuple[ElementId, ...] = ()


class VpnTunnel(NirElement):
    """Tunnel IPsec.

    Attributes:
        enabled: tunnel actif.
        tunnel_interface: interface tunnel.
        gateway_ids: passerelles IKE.
        crypto_profile_id: profil cryptographique IPsec.
    """

    enabled: bool = True
    tunnel_interface: str | None = None
    gateway_ids: tuple[ElementId, ...] = ()
    crypto_profile_id: ElementId | None = None


class RoutingProtocol(NirElement):
    """Protocole de routage dynamique d'un routeur virtuel ou logique.

    Attributes:
        protocol: protocole (``bgp``, ``ospf``, ``ospfv3``, ``rip``…).
        router: routeur porteur.
        enabled: protocole actif ; ``None`` si la configuration ne le dit pas.
    """

    protocol: str
    router: str
    enabled: bool | None = None
