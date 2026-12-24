"""Conventions Cisco partagées par les parseurs, le renderer et l'audit (ADR-0018).

Deux sources sont prises en charge :

* le texte de ``show running-config`` d'un ASA ou d'un FTD ;
* le JSON de l'API REST du FMC, enregistré dans un fichier.

Chaque élément lu dans un texte garde ses **lignes d'origine** (``cisco.source``) et une empreinte
de ses faits (``cisco.digest``) : le renderer réécrit les lignes telles quelles tant que les faits
n'ont pas changé, et ne régénère que ce qui a été modifié.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Mapping
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import AddressObject, ServiceObject
from fwaudit.model.policy import Action, Context

PARSER_NAME: Final = "cisco.asa"
PARSER_VERSION: Final = "1.0.0"
FMC_PARSER_NAME: Final = "cisco.fmc"
FMC_PARSER_VERSION: Final = "1.0.0"

# --- Extensions --------------------------------------------------------------------------------
EXT_SOURCE: Final = "cisco.source"  # lignes d'origine : [[rang du bloc, texte], …]
EXT_DIGEST: Final = "cisco.digest"  # empreinte des faits lus
EXT_PLATFORM: Final = "cisco.platform"  # « asa » ou « ftd »
EXT_VERSION: Final = "cisco.version"  # ligne de version du fichier
EXT_HOSTNAME: Final = "cisco.hostname"  # rang de la commande hostname, si elle est présente
EXT_IMPLICIT: Final = "cisco.implicit"  # élément créé par l'analyse (valeur écrite en clair)
EXT_LITERAL: Final = "cisco.literal"  # écriture d'origine d'une adresse en clair
EXT_UNRESOLVED: Final = "cisco.unresolved"  # nom cité mais non défini, ou définition illisible
EXT_REFERENCED: Final = "cisco.referenced"  # objet cité par une commande non analysée
EXT_ANY: Final = "cisco.any"  # objet ou groupe de services qui couvre tout (« ip »)
EXT_GROUP_TYPE: Final = "cisco.group_type"  # nature d'un object-group de services
EXT_EXTRA: Final = "cisco.extra"  # sous-commandes d'interface non modélisées
EXT_SECURITY_LEVEL: Final = "cisco.security_level"
EXT_ACL: Final = "cisco.acl"  # nom de l'access-list d'une base de règles
EXT_FALLS_THROUGH: Final = "cisco.falls_through"  # la base est suivie de l'ACL globale
EXT_OPTIONS: Final = "cisco.options"  # options d'une règle non modélisées
EXT_GLOBAL_LOG: Final = "cisco.global_log"  # journalisée par le réglage global, sans « log »
EXT_APPROXIMATED: Final = "cisco.approximated"  # critères non représentables dans le NIR
EXT_RULE_ID: Final = "cisco.rule_id"  # FTD : identifiant de la règle FMC
EXT_POLICY: Final = "cisco.policy"  # politique d'accès FMC d'origine
EXT_SECTION: Final = "cisco.section"  # section FMC (Mandatory, Default)
EXT_ACTION: Final = "cisco.action"  # action FMC sans équivalent exact
EXT_NAT_OBJECT: Final = "cisco.nat_object"  # NAT d'objet : nom de l'objet
EXT_NAT_MAPPED: Final = "cisco.nat_mapped"  # mots du côté traduit (interface, pat-pool…)
EXT_IMPLICIT_PERMIT: Final = "cisco.implicit_permit"  # flux permis par niveau de sécurité
EXT_ADMIN_ANY: Final = "cisco.admin_from_any"  # administration ouverte à toute adresse
EXT_SHARED_ADMIN: Final = "cisco.shared_admin"  # NTP réglé dans le contexte système
EXT_BLOCK: Final = "cisco.block"  # nature d'un bloc conservé
EXT_FMC_ID: Final = "cisco.fmc_id"  # identifiant de l'objet dans le FMC
EXT_SETTINGS: Final = "cisco.settings"  # attributs FMC non modélisés

PLATFORM_ASA: Final = "asa"
PLATFORM_FTD: Final = "ftd"
PLATFORM_FMC: Final = "fmc"
BLOCK_ACE: Final = "ace"
SINGLE_CONTEXT: Final = "default"

# --- Vocabulaire -------------------------------------------------------------------------------
PROTOCOLS: Final[Mapping[str, int]] = {
    "icmp": 1,
    "igmp": 2,
    "ipinip": 4,
    "tcp": 6,
    "igrp": 9,
    "udp": 17,
    "gre": 47,
    "pptp": 47,
    "esp": 50,
    "ipsec": 50,
    "ah": 51,
    "icmp6": 58,
    "eigrp": 88,
    "ospf": 89,
    "nos": 94,
    "pim": 103,
    "pcp": 108,
    "snp": 109,
    "sctp": 132,
}
PROTOCOL_NAMES: Final[Mapping[int, str]] = {
    number: name
    for name, number in PROTOCOLS.items()
    if name not in {"pptp", "ipsec"}  # synonymes
}
ALL_PROTOCOLS: Final = "ip"
ANY_WORDS: Final = frozenset({"any", "any4", "any6"})

# Ports désignés par un nom dans ``show running-config``.
PORTS: Final[Mapping[str, int]] = {
    "echo": 7,
    "discard": 9,
    "daytime": 13,
    "chargen": 19,
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "time": 37,
    "nameserver": 42,
    "whois": 43,
    "tacacs": 49,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "gopher": 70,
    "finger": 79,
    "www": 80,
    "http": 80,
    "hostname": 101,
    "pop2": 109,
    "pop3": 110,
    "sunrpc": 111,
    "ident": 113,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "xdmcp": 177,
    "bgp": 179,
    "irc": 194,
    "dnsix": 195,
    "ldap": 389,
    "mobile-ip": 434,
    "https": 443,
    "pim-auto-rp": 496,
    "isakmp": 500,
    "syslog": 514,
    "lpd": 515,
    "talk": 517,
    "rip": 520,
    "uucp": 540,
    "klogin": 543,
    "kshell": 544,
    "rtsp": 554,
    "ldaps": 636,
    "kerberos": 750,
    "lotusnotes": 1352,
    "citrix-ica": 1494,
    "sqlnet": 1521,
    "radius": 1645,
    "radius-acct": 1646,
    "h323": 1720,
    "pptp": 1723,
    "nfs": 2049,
    "ctiqbe": 2748,
    "cifs": 3020,
    "sip": 5060,
    "aol": 5190,
    "secureid-udp": 5510,
    "pcanywhere-data": 5631,
    "pcanywhere-status": 5632,
    "vxlan": 4789,
}
# Le même mot désigne deux ports selon le protocole.
TCP_PORTS: Final[Mapping[str, int]] = {"exec": 512, "login": 513, "cmd": 514, "rsh": 514}
UDP_PORTS: Final[Mapping[str, int]] = {"biff": 512, "who": 513}
MAX_PORT: Final = 65535

ICMP_TYPES: Final[Mapping[str, int]] = {
    "echo-reply": 0,
    "unreachable": 3,
    "source-quench": 4,
    "redirect": 5,
    "alternate-address": 6,
    "echo": 8,
    "router-advertisement": 9,
    "router-solicitation": 10,
    "time-exceeded": 11,
    "parameter-problem": 12,
    "timestamp-request": 13,
    "timestamp-reply": 14,
    "information-request": 15,
    "information-reply": 16,
    "mask-request": 17,
    "mask-reply": 18,
    "traceroute": 30,
    "conversion-error": 31,
    "mobile-redirect": 32,
}
ICMP6_TYPES: Final[Mapping[str, int]] = {
    "unreachable": 1,
    "packet-too-big": 2,
    "time-exceeded": 3,
    "parameter-problem": 4,
    "echo": 128,
    "echo-reply": 129,
    "membership-query": 130,
    "membership-report": 131,
    "membership-reduction": 132,
    "router-solicitation": 133,
    "router-advertisement": 134,
    "neighbor-solicitation": 135,
    "neighbor-advertisement": 136,
    "neighbor-redirect": 137,
    "router-renumbering": 138,
}
LOG_LEVELS: Final = (
    "emergencies",
    "alerts",
    "critical",
    "errors",
    "warnings",
    "notifications",
    "informational",
    "debugging",
)
#: Niveaux des messages de refus par ACL (106023) et de fin de connexion (302014, 302016).
DENY_LOG_LEVEL: Final = 4
CONNECTION_LOG_LEVEL: Final = 6

GROUP_NETWORK: Final = "network"
GROUP_SERVICE: Final = "service"
GROUP_PROTOCOL: Final = "protocol"
GROUP_ICMP: Final = "icmp-type"
TYPED_SERVICES: Final[Mapping[str, tuple[int, ...]]] = {
    "tcp": (6,),
    "udp": (17,),
    "tcp-udp": (6, 17),
}


def port_number(word: str, protocol: int | None = None) -> int:
    """Numéro d'un port écrit en chiffres ou par son nom.

    Raises:
        ValueError: port inconnu ou hors bornes.
    """
    own = {PROTOCOLS["tcp"]: TCP_PORTS, PROTOCOLS["udp"]: UDP_PORTS}.get(protocol or 0, {})
    known = own.get(word, PORTS.get(word))
    value = known if known is not None else int(word)
    if not 0 <= value <= MAX_PORT:
        msg = f"port hors bornes : {word}"
        raise ValueError(msg)
    return value


def protocol_number(word: str) -> int:
    """Numéro d'un protocole écrit en chiffres ou par son nom.

    Raises:
        ValueError: protocole inconnu.
    """
    return PROTOCOLS[word] if word in PROTOCOLS else int(word)


def netmask(network: str) -> str:
    """Réseau IPv4 au format « adresse masque », réseau IPv6 au format CIDR."""
    parsed = ipaddress.ip_network(network, strict=False)
    if isinstance(parsed, ipaddress.IPv6Network):
        return str(parsed)
    return f"{parsed.network_address} {parsed.netmask}"


def as_strings(value: object) -> list[str]:
    """Chaînes d'une liste JSON (vide si ``value`` n'en est pas une)."""
    return [str(item) for item in value] if isinstance(value, list) else []


def source_lines(element: NirElement) -> list[tuple[int, str]]:
    """Lignes d'origine d'un élément : (rang du bloc, texte)."""
    raw = element.vendor_extensions.get(EXT_SOURCE)
    found: list[tuple[int, str]] = []
    for item in raw if isinstance(raw, list) else []:
        match item:
            case [int() as rank, str() as text]:
                found.append((rank, text))
    return found


# --- Empreinte des faits ----------------------------------------------------------------------
_IGNORED: Final = frozenset({"id", "source_ref", "vendor_extensions"})


def labels_of(context: Context) -> dict[str, JsonValue]:
    """Désignation de chaque élément, indépendante des identifiants.

    Un élément implicite est désigné par sa valeur : la modifier change l'empreinte des règles
    qui le citent, puisqu'il est écrit en clair dans leurs lignes.
    """
    labels: dict[str, JsonValue] = {}
    for element in iter_elements(context):
        label: JsonValue = element.name
        inline = element.vendor_extensions.get(EXT_IMPLICIT)
        if inline and isinstance(element, AddressObject | ServiceObject):
            label = [element.name, _facts(element.model_dump(mode="json"), {})]
        labels[element.id] = label
    return labels


def _facts(value: JsonValue, labels: Mapping[str, JsonValue]) -> JsonValue:
    if isinstance(value, dict):
        return {k: _facts(v, labels) for k, v in value.items() if k not in _IGNORED}
    if isinstance(value, list):
        return [_facts(item, labels) for item in value]
    return labels.get(value, value) if isinstance(value, str) else value


def digest(element: NirElement, labels: Mapping[str, JsonValue]) -> str:
    """Empreinte des faits d'un élément : révèle une modification faite depuis l'import."""
    facts = _facts(element.model_dump(mode="json"), labels)
    text = json.dumps(facts, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


# --- FMC (JSON de l'API REST) -------------------------------------------------------------------
FMC_SECRET_KEYS: Final[Mapping[str, str]] = {
    "password": "password",  # nosec B105 - nom de champ, pas une valeur
    "authPassword": "password",
    "privPassword": "password",
    "encryptionPassword": "password",
    "communityString": "snmp_community",
    "community": "snmp_community",
    "secret": "shared_secret",  # nosec B105
    "sharedSecret": "shared_secret",
    "preSharedKey": "psk",
    "manualPreSharedKey": "psk",
    "regKey": "registration_key",
    "privateKey": "private_key",
}
FMC_ACTIONS: Final[Mapping[str, Action]] = {
    "ALLOW": Action.ALLOW,
    "PERMIT": Action.ALLOW,  # action par défaut « autoriser avec inspection »
    "TRUST": Action.ALLOW,
    "NETWORK_DISCOVERY": Action.ALLOW,  # action par défaut : autorise et découvre le réseau
    "BLOCK": Action.DENY,
    "BLOCK_RESET": Action.REJECT,
    "BLOCK_INTERACTIVE": Action.DENY,
    "BLOCK_RESET_INTERACTIVE": Action.REJECT,
}
FMC_MONITOR: Final = "MONITOR"  # journalise seulement : l'évaluation continue
FMC_INHERIT: Final = "INHERIT_FROM_PARENT"
FMC_SECTIONS: Final = ("Mandatory", "Default")
