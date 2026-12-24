"""Conventions Junos partagées par le parseur, le renderer et l'audit (ADR-0019).

Quelle que soit l'écriture importée (``display set``, accolades ou XML), la configuration est
ramenée à une suite d'**instructions** : le chemin complet, mot à mot, tel que l'écrit
``display set``. Chaque élément garde ses instructions d'origine (``juniper.source``) et une
empreinte de ses faits (``juniper.digest``).

Les applications prédéfinies ``junos-*`` font partie du système, pas de la configuration : seules
celles dont la définition est connue figurent dans :data:`PREDEFINED`. Les autres restent
inconnues, sauf si le fichier importé contient le groupe ``junos-defaults``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import AddressObject, ServiceObject
from fwaudit.model.policy import AdminService, Context
from fwaudit.vendors.provenance import digest_of, facts, ranked_lines

PARSER_NAME: Final = "juniper.junos"
PARSER_VERSION: Final = "1.0.0"

# --- Extensions --------------------------------------------------------------------------------
EXT_SOURCE: Final = "juniper.source"  # instructions d'origine : [[rang, texte], …]
EXT_DIGEST: Final = "juniper.digest"  # empreinte des faits lus
EXT_INHERITED: Final = "juniper.inherited"  # groupes (apply-groups) dont l'élément hérite
EXT_PREFIX: Final = "juniper.prefix"  # chemin du système logique (« logical-systems LS »)
EXT_BOOK: Final = "juniper.address_book"  # carnet d'adresses autre que « global »
EXT_IMPLICIT: Final = "juniper.implicit"  # élément créé par l'analyse (valeur en clair, terme)
EXT_PREDEFINED: Final = "juniper.predefined"  # application prédéfinie, any-ipv4, junos-host…
EXT_UNRESOLVED: Final = "juniper.unresolved"  # nom cité mais non défini, ou illisible
EXT_REFERENCED: Final = "juniper.referenced"  # cité par une instruction non analysée
EXT_APPROXIMATED: Final = "juniper.approximated"  # critères non représentables dans le NIR
EXT_OPTIONS: Final = "juniper.options"  # options non modélisées, sans effet sur le trafic visé
EXT_SCOPE: Final = "juniper.scope"  # « zone-pair » ou « global »
EXT_RULE_SET: Final = "juniper.rule_set"  # rule-set d'une règle NAT
EXT_RULE_SET_ZONES: Final = "juniper.rule_set_zones"  # zones du rule-set à l'import
EXT_POOL: Final = "juniper.pool"  # pool NAT (« source » ou « destination »)
EXT_NAT_OFF: Final = "juniper.nat_off"  # règle d'exemption (« off »)
EXT_INBOUND: Final = "juniper.host_inbound"  # lignes host-inbound-traffic
EXT_INBOUND_DIGEST: Final = "juniper.host_inbound_digest"
EXT_SERVICES_ONLY: Final = "juniper.services_only"  # administration sans réglages globaux
# Valeurs lues, pour distinguer une ligne d'origine encore exacte d'une valeur modifiée depuis.
EXT_DEVICE_NAME: Final = "juniper.device_name"
EXT_DEFAULT_ACTION: Final = "juniper.default_action"
EXT_BLOCK: Final = "juniper.block"  # nature d'un bloc conservé
EXT_PACKET_MODE: Final = "juniper.packet_mode"  # politique non appliquée (mode paquet)
EXT_NO_SCREEN: Final = "juniper.zones_without_screen"
EXT_ROOT_LOGIN: Final = "juniper.root_login"  # connexion SSH de root autorisée
EXT_IMPLICIT_POLICY: Final = "juniper.no_policy"  # aucune politique dans le contexte

SCOPE_PAIR: Final = "zone-pair"
SCOPE_GLOBAL: Final = "global"
BLOCK_POLICY: Final = "policy"  # politique illisible, mise de côté
BLOCK_NAT: Final = "nat"  # règle NAT illisible, mise de côté
SINGLE_CONTEXT: Final = "default"
HOST_ZONE: Final = "junos-host"  # le pare-feu lui-même
GLOBAL_BOOK: Final = "global"
DEFAULTS_GROUP: Final = "junos-defaults"
MANAGEMENT_PORTS: Final = ("fxp0", "em0", "me0", "vme")
DEFAULT_PREFERENCE: Final = 5  # préférence d'une route statique
NAT_KINDS: Final = ("static", "destination", "source")

# --- Vocabulaire -------------------------------------------------------------------------------
PROTOCOLS: Final[Mapping[str, int]] = {
    "icmp": 1,
    "igmp": 2,
    "ipip": 4,
    "tcp": 6,
    "egp": 8,
    "udp": 17,
    "rsvp": 46,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmp6": 58,
    "icmpv6": 58,
    "ospf": 89,
    "pim": 103,
    "vrrp": 112,
    "sctp": 132,
}
PROTOCOL_NAMES: Final[Mapping[int, str]] = {
    number: name for name, number in PROTOCOLS.items() if name != "icmpv6"
}
PORTS: Final[Mapping[str, int]] = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "tacacs": 49,
    "domain": 53,
    "bootps": 67,
    "dhcp": 67,
    "bootpc": 68,
    "tftp": 69,
    "finger": 79,
    "http": 80,
    "pop3": 110,
    "sunrpc": 111,
    "ident": 113,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "syslog": 514,
    "rip": 520,
    "ldp": 646,
    "radius": 1812,
    "radacct": 1813,
    "nfsd": 2049,
}
MAX_PORT: Final = 65535
ICMP_TYPES: Final[Mapping[str, int]] = {
    "echo-reply": 0,
    "unreachable": 3,
    "source-quench": 4,
    "redirect": 5,
    "echo-request": 8,
    "router-advertisement": 9,
    "router-solicit": 10,
    "time-exceeded": 11,
    "parameter-problem": 12,
    "timestamp": 13,
    "timestamp-reply": 14,
    "info-request": 15,
    "info-reply": 16,
    "mask-request": 17,
    "mask-reply": 18,
}
ICMP6_TYPES: Final[Mapping[str, int]] = {
    "destination-unreachable": 1,
    "packet-too-big": 2,
    "time-exceeded": 3,
    "parameter-problem": 4,
    "echo-request": 128,
    "echo-reply": 129,
    "membership-query": 130,
    "membership-report": 131,
    "membership-termination": 132,
    "router-solicit": 133,
    "router-advertisement": 134,
    "neighbor-solicit": 135,
    "neighbor-advertisement": 136,
    "redirect": 137,
}
# Services que ``host-inbound-traffic system-services`` ouvre vers le pare-feu.
INBOUND_SERVICES: Final = frozenset(
    {
        "bootp",
        "dhcp",
        "dhcpv6",
        "dns",
        "finger",
        "ftp",
        "ident-reset",
        "http",
        "https",
        "ike",
        "lsping",
        "netconf",
        "ntp",
        "ping",
        "r2cp",
        "reverse-ssh",
        "reverse-telnet",
        "rlogin",
        "rpm",
        "rsh",
        "sip",
        "snmp",
        "snmp-trap",
        "ssh",
        "telnet",
        "tftp",
        "traceroute",
        "webapi-clear-text",
        "webapi-ssl",
        "xnm-clear-text",
        "xnm-ssl",
    }
)
# Services d'administration à activer aussi sous ``system services`` pour répondre.
SYSTEM_SERVICES: Final[Mapping[str, tuple[str, ...]]] = {
    "ssh": ("ssh",),
    "telnet": ("telnet",),
    "ftp": ("ftp",),
    "http": ("web-management", "http"),
    "https": ("web-management", "https"),
    "netconf": ("netconf",),
    "xnm-clear-text": ("xnm-clear-text",),
    "xnm-ssl": ("xnm-ssl",),
}

# --- Applications prédéfinies ------------------------------------------------------------------
Term = tuple[int, int | None, int | None, int | None]  # protocole, port, dernier port, type ICMP


def _tcp(first: int, last: int | None = None) -> Term:
    return 6, first, last or first, None


def _udp(first: int, last: int | None = None) -> Term:
    return 17, first, last or first, None


# Relevé dans la table des applications prédéfinies de Batfish (licence Apache 2.0) : seules les
# applications dont protocole et ports y sont décrits sont reprises.
PREDEFINED: Final[Mapping[str, tuple[Term, ...]]] = {
    "junos-aol": (_tcp(5190, 5193),),
    "junos-bgp": (_tcp(179),),
    "junos-biff": (_udp(512),),
    "junos-bootpc": (_udp(68),),
    "junos-bootps": (_udp(67),),
    "junos-chargen": (_udp(19),),
    "junos-cvspserver": (_tcp(2401),),
    "junos-dhcp-client": (_udp(68),),
    "junos-dhcp-relay": (_udp(67),),
    "junos-dhcp-server": (_udp(67),),
    "junos-discard": (_udp(9),),
    "junos-dns-tcp": (_tcp(53),),
    "junos-dns-udp": (_udp(53),),
    "junos-echo": (_udp(7),),
    "junos-finger": (_tcp(79),),
    "junos-ftp": (_tcp(21),),
    "junos-ftp-data": (_tcp(20),),
    "junos-gnutella": (_udp(6346, 6347),),
    "junos-gopher": (_tcp(70),),
    "junos-gprs-gtp-c": (_udp(2123),),
    "junos-gprs-gtp-u": (_udp(2152),),
    "junos-gprs-gtp-v0": (_udp(3386),),
    "junos-gre": ((47, None, None, None),),
    "junos-gtp": (_udp(2123),),
    "junos-h323": (_tcp(1720), _udp(1719), _tcp(1503), _tcp(389), _tcp(522), _tcp(1731)),
    "junos-http": (_tcp(80),),
    "junos-http-ext": (_tcp(7001),),
    "junos-https": (_tcp(443),),
    "junos-icmp-all": ((1, None, None, None),),
    "junos-icmp-ping": ((1, None, None, 8),),
    "junos-icmp6-all": ((58, None, None, None),),
    "junos-ike": (_udp(500),),
    "junos-ike-nat": (_udp(4500),),
    "junos-imap": (_tcp(143),),
    "junos-imaps": (_tcp(993),),
    "junos-ldap": (_tcp(389),),
    "junos-ldp-tcp": (_tcp(646),),
    "junos-ldp-udp": (_udp(646),),
    "junos-mgcp-ca": (_udp(2727),),
    "junos-mgcp-ua": (_udp(2427),),
    "junos-ms-sql": (_tcp(1433),),
    "junos-msn": (_tcp(1863),),
    "junos-nbds": (_udp(138),),
    "junos-nbname": (_udp(137),),
    "junos-netbios-session": (_tcp(139),),
    "junos-nntp": (_tcp(119),),
    "junos-ntp": (_udp(123),),
    "junos-pc-anywhere": (_udp(5632),),
    "junos-ping": ((1, None, None, None),),
    "junos-pop3": (_tcp(110),),
    "junos-pptp": (_tcp(1723),),
    "junos-printer": (_tcp(515),),
    "junos-radius": (_udp(1812),),
    "junos-rdp": (_tcp(3389),),
    "junos-rip": (_udp(520),),
    "junos-smb": (_tcp(139), _tcp(445)),
    "junos-smb-session": (_tcp(445),),
    "junos-smtp": (_tcp(25),),
    "junos-smtps": (_tcp(587), _tcp(465)),
    "junos-ssh": (_tcp(22),),
    "junos-stun-tcp": (_tcp(3478, 3479),),
    "junos-stun-udp": (_udp(3478, 3479),),
    "junos-syslog": (_udp(514),),
    "junos-telnet": (_tcp(23),),
    "junos-tftp": (_udp(69),),
}
PREDEFINED_SETS: Final[Mapping[str, tuple[str, ...]]] = {
    "junos-cifs": ("junos-netbios-session", "junos-smb-session"),
    "junos-mgcp": ("junos-mgcp-ca", "junos-mgcp-ua"),
    "junos-routing-inbound": ("junos-bgp", "junos-rip", "junos-ldp-tcp", "junos-ldp-udp"),
    "junos-stun": ("junos-stun-tcp", "junos-stun-udp"),
}
# RPC : le numéro de programme ou l'UUID ouvre des ports dynamiques, hors du NIR.
RPC_PREFIXES: Final[Mapping[str, int]] = {"junos-sun-rpc": 111, "junos-ms-rpc": 135}


def port_number(word: str) -> int:
    """Numéro d'un port écrit en chiffres ou par son nom.

    Raises:
        ValueError: port inconnu ou hors bornes.
    """
    value = PORTS[word] if word in PORTS else int(word)
    if not 0 <= value <= MAX_PORT:
        msg = f"port hors bornes : {word}"
        raise ValueError(msg)
    return value


# --- Écriture d'une instruction ----------------------------------------------------------------
_SPECIAL: Final = frozenset(' \t\n\r;{}[]"#')


def quote(word: str) -> str:
    """Mot tel que l'écrit ``display set`` : entre guillemets s'il contient un séparateur."""
    if word and not _SPECIAL.intersection(word) and not word.startswith("/*"):
        return word
    escaped = word.replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\r", "").replace("\n", "\\n").replace("\t", "\\t")
    return f'"{escaped}"'


def command(words: Iterable[str], verb: str = "set") -> str:
    """Instruction complète sur une ligne."""
    return " ".join([verb, *map(quote, words)])


_WORD: Final = re.compile(r'"(?:[^"\\]|\\.)*"|\S+', re.DOTALL)
_ESCAPES: Final = {"n": "\n", "t": "\t", "r": ""}


def unquote(text: str) -> str:
    """Contenu d'une chaîne entre guillemets (guillemet final absent toléré)."""
    body = text[1:-1] if len(text) > 1 and text.endswith('"') else text[1:]
    return re.sub(r"\\(.)", lambda m: _ESCAPES.get(m[1], m[1]), body, flags=re.DOTALL)


def split_command(text: str) -> tuple[str, ...]:
    """Mots d'une instruction écrite par :func:`command`, verbe compris."""
    return tuple(unquote(w) if w.startswith('"') else w for w in _WORD.findall(text))


# --- Provenance --------------------------------------------------------------------------------


def source_lines(element: NirElement) -> list[tuple[int, str]]:
    """Instructions d'origine d'un élément : (rang, texte)."""
    return ranked_lines(element.vendor_extensions.get(EXT_SOURCE))


def labels_of(context: Context) -> dict[str, JsonValue]:
    """Désignation de chaque élément, indépendante des identifiants.

    Un élément implicite est désigné par sa valeur (il est écrit en clair) ; une adresse l'est
    aussi par son carnet, deux carnets pouvant porter le même nom.
    """
    labels: dict[str, JsonValue] = {}
    for element in iter_elements(context):
        extensions = element.vendor_extensions
        label: JsonValue = element.name
        if extensions.get(EXT_BOOK):
            label = [element.name, extensions[EXT_BOOK]]
        if extensions.get(EXT_IMPLICIT) and isinstance(element, AddressObject | ServiceObject):
            label = [element.name, facts(element.model_dump(mode="json"), {})]
        labels[element.id] = label
    return labels


def inbound_digest(services: Iterable[AdminService]) -> str:
    """Empreinte des services ouverts, pour savoir s'ils ont été modifiés depuis l'import."""
    return digest_of([f"{s.interface_id} {' '.join(sorted(s.protocols))}" for s in services])
