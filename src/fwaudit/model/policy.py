"""Politique, NAT, routage, administration et structure du document NIR (ADR-0004 §1, §3, §5).

La sémantique d'évaluation est **explicite** : portée des bases de règles (globale, paire de
zones, interface), étape (pré, principale, post, défaut), action implicite de fin de base
(jamais matérialisée en règle ordinaire), moment d'évaluation du NAT et espace d'adresses
(pré ou post-NAT) des règles de sécurité.
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, field_validator, model_validator

from fwaudit.model.base import ElementId, NirElement, NirModel, Sha256, Vendor
from fwaudit.model.objects import (
    AddressGroup,
    AddressObject,
    Application,
    Interface,
    RefList,
    Schedule,
    SecretRef,
    SecurityProfileRef,
    ServiceGroup,
    ServiceObject,
    UserGroup,
    Zone,
    check_ref_list,
)


class Action(StrEnum):
    """Action d'une règle de sécurité."""

    ALLOW = "allow"
    DENY = "deny"
    REJECT = "reject"


class AddressSpace(StrEnum):
    """Espace d'adresses dans lequel une règle de sécurité est exprimée."""

    PRE_NAT = "pre_nat"
    POST_NAT = "post_nat"


class LogSetting(NirModel):
    """Journalisation d'une règle.

    Attributes:
        at_start: journalise l'ouverture de session.
        at_end: journalise la fin de session.
    """

    at_start: bool = False
    at_end: bool = False


class SecurityRule(NirElement):
    """Règle de sécurité (filtrage).

    Les listes de références valent « any » explicitement ; une liste vide est refusée.

    Attributes:
        enabled: règle active.
        action: action appliquée.
        source_zones: zones source.
        destination_zones: zones destination.
        sources: adresses source.
        destinations: adresses destination.
        negate_source: négation des sources.
        negate_destination: négation des destinations.
        services: services.
        applications: applications.
        users: groupes d'utilisateurs.
        schedule_id: plage horaire.
        profile_ids: profils de sécurité appliqués.
        log: journalisation.
        address_space: adresses exprimées avant ou après NAT.
    """

    enabled: bool = True
    action: Action
    source_zones: RefList = "any"
    destination_zones: RefList = "any"
    sources: RefList = "any"
    destinations: RefList = "any"
    negate_source: bool = False
    negate_destination: bool = False
    services: RefList = "any"
    applications: RefList = "any"
    users: RefList = "any"
    schedule_id: ElementId | None = None
    profile_ids: tuple[ElementId, ...] = ()
    log: LogSetting = LogSetting()
    address_space: AddressSpace = AddressSpace.PRE_NAT

    @model_validator(mode="after")
    def _check_refs(self) -> Self:
        for label in (
            "source_zones",
            "destination_zones",
            "sources",
            "destinations",
            "services",
            "applications",
            "users",
        ):
            check_ref_list(getattr(self, label), label)
        return self


class MatchScope(StrEnum):
    """Portée d'une base de règles."""

    GLOBAL = "global"
    ZONE_PAIR = "zone_pair"
    INTERFACE_IN = "interface_in"
    INTERFACE_OUT = "interface_out"


class Stage(StrEnum):
    """Étape d'une base de règles dans la chaîne d'évaluation."""

    PRE = "pre"
    MAIN = "main"
    POST = "post"
    DEFAULT = "default"


class Rulebase(NirElement):
    """Base de règles ordonnée (premier correspondant), avec sa sémantique d'évaluation.

    Attributes:
        match_scope: portée.
        stage: étape.
        order: position dans la chaîne d'évaluation (croissante).
        interface_id: interface concernée (portées ``interface_*``).
        implicit_action: action implicite en fin de base.
        implicit_log: journalisation de l'action implicite.
        rules: règles dans l'ordre d'évaluation.
    """

    match_scope: MatchScope = MatchScope.GLOBAL
    stage: Stage = Stage.MAIN
    order: int = 0
    interface_id: ElementId | None = None
    implicit_action: Action = Action.DENY
    implicit_log: bool = False
    rules: tuple[SecurityRule, ...] = ()

    @model_validator(mode="after")
    def _check_scope(self) -> Self:
        needs_interface = self.match_scope in {MatchScope.INTERFACE_IN, MatchScope.INTERFACE_OUT}
        if needs_interface != (self.interface_id is not None):
            raise ValueError("interface_id requise pour une portée par interface, et seulement là")
        return self


class NatType(StrEnum):
    """Nature d'une règle NAT."""

    STATIC = "static"
    DYNAMIC = "dynamic"
    SOURCE = "source"
    DESTINATION = "destination"
    BIDIRECTIONAL = "bidirectional"


class NatRule(NirElement):
    """Règle de traduction d'adresses.

    Attributes:
        enabled: règle active.
        nat_type: nature de la traduction.
        source_zones: zones source.
        destination_zones: zones destination.
        original_sources: sources d'origine.
        original_destinations: destinations d'origine.
        original_services: services d'origine.
        translated_source_id: source traduite (objet ou groupe d'adresses).
        translated_destination_id: destination traduite.
        translated_service_id: service traduit.
    """

    enabled: bool = True
    nat_type: NatType
    source_zones: RefList = "any"
    destination_zones: RefList = "any"
    original_sources: RefList = "any"
    original_destinations: RefList = "any"
    original_services: RefList = "any"
    translated_source_id: ElementId | None = None
    translated_destination_id: ElementId | None = None
    translated_service_id: ElementId | None = None

    @model_validator(mode="after")
    def _check_refs(self) -> Self:
        for label in (
            "source_zones",
            "destination_zones",
            "original_sources",
            "original_destinations",
            "original_services",
        ):
            check_ref_list(getattr(self, label), label)
        return self


class NatEvaluation(StrEnum):
    """Moment d'évaluation du NAT par rapport à la politique de sécurité."""

    BEFORE_POLICY = "before_policy"
    AFTER_POLICY = "after_policy"


class NatRulebase(NirElement):
    """Base de règles NAT ordonnée.

    Attributes:
        evaluation: avant ou après la politique de sécurité.
        order: position dans la chaîne d'évaluation.
        rules: règles dans l'ordre d'évaluation.
    """

    evaluation: NatEvaluation
    order: int = 0
    rules: tuple[NatRule, ...] = ()


class Route(NirElement):
    """Route statique (le routage dynamique est hors périmètre v1).

    Attributes:
        destination: réseau de destination CIDR.
        gateway: passerelle.
        interface_id: interface de sortie.
        metric: métrique ou distance administrative.
    """

    destination: str
    gateway: str | None = None
    interface_id: ElementId | None = None
    metric: int = Field(default=0, ge=0)

    @field_validator("destination")
    @classmethod
    def _check_destination(cls, value: str) -> str:
        ipaddress.ip_network(value, strict=True)
        return value

    @field_validator("gateway")
    @classmethod
    def _check_gateway(cls, value: str | None) -> str | None:
        if value is not None:
            ipaddress.ip_address(value)
        return value


class AdminService(NirModel):
    """Services d'administration ouverts sur une interface.

    Attributes:
        interface_id: interface.
        protocols: protocoles autorisés (``ssh``, ``https``, ``snmp``…).
    """

    interface_id: ElementId
    protocols: tuple[str, ...]


class LocalAccount(NirModel):
    """Compte local d'administration (le secret n'est jamais conservé en clair).

    Attributes:
        name: identifiant du compte.
        role: profil ou rôle d'origine.
        password: référence au secret.
    """

    name: str
    role: str | None = None
    password: SecretRef | None = None


class AdminAccess(NirElement):
    """Paramètres d'administration de l'équipement.

    Attributes:
        services: services d'administration par interface.
        banner: bannière de connexion.
        aaa_servers: serveurs AAA.
        ntp_servers: serveurs NTP.
        syslog_servers: serveurs syslog.
        snmp_versions: versions SNMP actives.
        snmp_communities: communautés SNMP (références de secrets).
        local_accounts: comptes locaux.
        session_timeout_minutes: délai d'inactivité des sessions d'administration.
    """

    services: tuple[AdminService, ...] = ()
    banner: str | None = None
    aaa_servers: tuple[str, ...] = ()
    ntp_servers: tuple[str, ...] = ()
    syslog_servers: tuple[str, ...] = ()
    snmp_versions: tuple[str, ...] = ()
    snmp_communities: tuple[SecretRef, ...] = ()
    local_accounts: tuple[LocalAccount, ...] = ()
    session_timeout_minutes: int | None = Field(default=None, ge=0)


class UnparsedBlock(NirElement):
    """Bloc de configuration non compris par le parseur, conservé tel quel.

    Attributes:
        text: texte brut d'origine.
        reason: raison de la non-reconnaissance.
    """

    text: str
    reason: str


class Context(NirElement):
    """Contexte logique : VDOM, vsys, contexte ASA, instance SRX, domaine Check Point.

    Attributes:
        kind: nature du contexte chez le constructeur.
    """

    kind: str = "default"
    interfaces: tuple[Interface, ...] = ()
    zones: tuple[Zone, ...] = ()
    routes: tuple[Route, ...] = ()
    addresses: tuple[AddressObject, ...] = ()
    address_groups: tuple[AddressGroup, ...] = ()
    services: tuple[ServiceObject, ...] = ()
    service_groups: tuple[ServiceGroup, ...] = ()
    applications: tuple[Application, ...] = ()
    schedules: tuple[Schedule, ...] = ()
    user_groups: tuple[UserGroup, ...] = ()
    security_profiles: tuple[SecurityProfileRef, ...] = ()
    rulebases: tuple[Rulebase, ...] = ()
    nat_rulebases: tuple[NatRulebase, ...] = ()
    admin_access: AdminAccess | None = None
    unparsed: tuple[UnparsedBlock, ...] = ()


class Device(NirElement):
    """Équipement.

    Attributes:
        vendor: constructeur.
        model: modèle matériel ou virtuel.
        os_version: version du système.
        contexts: contextes logiques.
    """

    vendor: Vendor
    model: str | None = None
    os_version: str | None = None
    contexts: tuple[Context, ...] = ()


class ImportMeta(NirModel):
    """Métadonnées d'import.

    Attributes:
        file_sha256: empreinte du fichier importé.
        imported_at: date d'import (avec fuseau).
        parser: nom du parseur.
        parser_version: version du parseur.
        detected_vendor: constructeur détecté.
    """

    file_sha256: Sha256
    imported_at: AwareDatetime
    parser: str
    parser_version: str
    detected_vendor: Vendor
