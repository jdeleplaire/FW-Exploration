"""Constantes FortiOS partagées par le parseur et le renderer (voir ADR-0016).

Les clés d'extension sont toutes préfixées ``fortinet.`` (espace de noms imposé par le NIR).
"""

from __future__ import annotations

import ipaddress
from typing import Final

from fwaudit.model.policy import Action

PARSER_NAME: Final = "fortinet.fortios"
PARSER_VERSION: Final = "1.0.0"

# --- Clés d'extension ---------------------------------------------------------------------------
EXT_SETTINGS: Final = "fortinet.settings"  # réglages non modélisés, réécrits à l'identique
EXT_BLOCKS: Final = "fortinet.blocks"  # sous-blocs « config » non modélisés d'une entrée
EXT_PREDEFINED: Final = "fortinet.predefined"  # objet livré par défaut par FortiOS
EXT_IMPLICIT: Final = "fortinet.implicit"  # élément créé à partir d'une référence
EXT_UNRESOLVED: Final = "fortinet.unresolved"  # nom cité mais non défini
EXT_INTERFACE_ZONE: Final = "fortinet.interface_zone"  # zone implicite d'une interface
EXT_FAMILY: Final = "fortinet.family"  # "ipv6" pour un objet de address6, addrgrp6, static6
EXT_VIP: Final = "fortinet.vip"  # adresse externe d'une IP virtuelle (firewall vip)
EXT_VIP_GROUP: Final = "fortinet.vip_group"  # groupe d'IP virtuelles (firewall vipgrp)
EXT_IPPOOL: Final = "fortinet.ippool"  # pool d'adresses de NAT source (firewall ippool)
EXT_COMPOSITE: Final = "fortinet.composite"  # service personnalisé à plusieurs protocoles
EXT_ANY_SERVICES: Final = "fortinet.any_services"  # services « tout protocole » (ALL)
EXT_ANY_MEMBERS: Final = "fortinet.any_members"  # membres « tout protocole » d'un groupe
EXT_PART: Final = "fortinet.part"  # partie d'un service personnalisé composite
EXT_POLICY_ID: Final = "fortinet.policyid"  # numéro de la politique (edit <n>)
EXT_NAMED: Final = "fortinet.named"  # la politique porte un « set name »
EXT_ADDRESS_FAMILY: Final = "fortinet.address_family"  # ipv4, ipv6 ou dual (srcaddr/srcaddr6)
EXT_ACTION: Final = "fortinet.action"  # action d'origine si elle diffère de l'action NIR
EXT_LOGTRAFFIC: Final = "fortinet.logtraffic"  # valeur d'origine de logtraffic
EXT_NAT: Final = "fortinet.nat"  # la politique applique un NAT source (set nat enable)
EXT_POOLNAME: Final = "fortinet.poolname"  # pools de NAT source cités par la politique
EXT_DERIVED: Final = "fortinet.derived"  # règle NAT déduite d'une politique ou d'une VIP
EXT_SERVICE_NEGATE: Final = "fortinet.service_negate"
EXT_SCHEDULE: Final = "fortinet.schedule"  # définition d'origine d'une plage horaire
EXT_ROUTE_ID: Final = "fortinet.route_id"
EXT_PATH: Final = "fortinet.path"  # chemin d'un bloc non analysé
EXT_AFTER_POLICY: Final = "fortinet.after_policy"  # section placée après les politiques
EXT_REPEAT: Final = "fortinet.repeat"  # rang d'une section répétée
EXT_POSITION: Final = "fortinet.position"  # rang d'une entrée parmi ses sœurs
EXT_VDOM_MODE: Final = "fortinet.vdom_mode"  # configuration multi-VDOM
EXT_HEADER: Final = "fortinet.header"  # lignes d'en-tête (#config-version…)
EXT_HOSTNAME: Final = "fortinet.hostname"  # présence de system global/hostname
EXT_CENTRAL: Final = "fortinet.central_management"  # gestion centrale déclarée (FortiManager)
EXT_SECTIONS: Final = "fortinet.sections"  # sections d'administration d'origine
EXT_DIGEST: Final = "fortinet.digest"  # empreinte des faits d'administration lus
EXT_SERVICES_ONLY: Final = "fortinet.services_only"  # accès réduit aux services d'interface

ROOT_VDOM: Final = "root"
ANY: Final = "any"
ALL: Final = "all"
#: Service prédéfini « tout protocole ».
ALL_SERVICE: Final = "ALL"
ENABLE: Final = "enable"
DISABLE: Final = "disable"
ALWAYS: Final = "always"
#: Section des politiques de sécurité.
POLICY_SECTION: Final = "firewall policy"
#: Jours d'une plage récurrente couvrant toute la semaine.
ALL_DAYS: Final = frozenset(
    {"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}
)
FAMILY_IPV6: Final = "ipv6"
FAMILY_IPV4: Final = "ipv4"
FAMILY_DUAL: Final = "dual"

#: Actions FortiOS vers le NIR ; l'action d'origine est conservée si elle n'est pas canonique.
ACTIONS: Final[dict[str, Action]] = {
    "accept": Action.ALLOW,
    "deny": Action.DENY,
    "ipsec": Action.ALLOW,
}
CANONICAL_ACTIONS: Final[dict[Action, str]] = {
    Action.ALLOW: "accept",
    Action.DENY: "deny",
    Action.REJECT: "deny",
}

#: Protocoles d'un service personnalisé, numéros IANA.
PORT_PROTOCOLS: Final[dict[str, int]] = {"tcp": 6, "udp": 17, "sctp": 132}
PROTOCOL_NAMES: Final[dict[int, str]] = {number: name for name, number in PORT_PROTOCOLS.items()}

#: Types de profils de sécurité cités par une politique (réglage → type). Le profil
#: d'inspection SSL (``ssl-ssh-profile``, souvent ``no-inspection``) n'en fait pas partie : il ne
#: filtre rien seul ; il reste conservé tel quel dans les réglages de la politique.
PROFILE_SETTINGS: Final = (
    "av-profile",
    "webfilter-profile",
    "dnsfilter-profile",
    "emailfilter-profile",
    "ips-sensor",
    "application-list",
    "file-filter-profile",
    "profile-group",
)

#: Objets livrés par défaut dans une sauvegarde FortiOS : jamais signalés comme inutilisés.
#: Liste établie d'après les configurations par défaut FortiOS 7.x (« à vérifier », ADR-0016).
PREDEFINED_ADDRESSES: Final = frozenset(
    {
        "all",
        "none",
        "FIREWALL_AUTH_PORTAL_ADDRESS",
        "FABRIC_DEVICE",
        "SSLVPN_TUNNEL_ADDR1",
        "SSLVPN_TUNNEL_IPv6_ADDR1",
        "login.microsoftonline.com",
        "login.microsoft.com",
        "login.windows.net",
        "gmail.com",
        "wildcard.google.com",
        "wildcard.dropbox.com",
        "G Suite",
        "Microsoft Office 365",
    }
)
PREDEFINED_SERVICES: Final = frozenset(
    {
        "ALL",
        "ALL_TCP",
        "ALL_UDP",
        "ALL_ICMP",
        "ALL_ICMP6",
        "GRE",
        "AH",
        "ESP",
        "AOL",
        "BGP",
        "DHCP",
        "DHCP6",
        "DNS",
        "FINGER",
        "FTP",
        "FTP_GET",
        "FTP_PUT",
        "GOPHER",
        "H323",
        "HTTP",
        "HTTPS",
        "IKE",
        "IMAP",
        "IMAPS",
        "Internet-Locator-Service",
        "IRC",
        "L2TP",
        "LDAP",
        "LDAP_UDP",
        "NetMeeting",
        "NFS",
        "NNTP",
        "NTP",
        "OSPF",
        "PC-Anywhere",
        "PING",
        "PING6",
        "TIMESTAMP",
        "INFO_REQUEST",
        "INFO_ADDRESS",
        "ONC-RPC",
        "DCE-RPC",
        "POP3",
        "POP3S",
        "PPTP",
        "QUAKE",
        "RAUDIO",
        "REXEC",
        "RIP",
        "RLOGIN",
        "RSH",
        "SCCP",
        "SIP",
        "SIP-MSNmessenger",
        "SAMBA",
        "SMTP",
        "SMTPS",
        "SNMP",
        "SSH",
        "SYSLOG",
        "TALK",
        "TELNET",
        "TFTP",
        "MGCP",
        "UUCP",
        "VDOLIVE",
        "WAIS",
        "WINFRAME",
        "X-WINDOWS",
        "MS-SQL",
        "MYSQL",
        "RDP",
        "VNC",
        "SQUID",
        "SOCKS",
        "WINS",
        "RADIUS",
        "RADIUS-OLD",
        "CVSPSERVER",
        "AFS3",
        "TRACEROUTE",
        "RTSP",
        "MMS",
        "KERBEROS",
        "SMB",
        "NONE",
        "webproxy",
        "Email Access",
        "Web Access",
        "Windows AD",
        "Exchange Server",
    }
)
PREDEFINED_SCHEDULES: Final = frozenset({"always", "none", "default-darrp-optimize"})

#: Réglages contenant un secret (valeur remplacée par une empreinte à l'import).
SECRET_SETTINGS: Final = frozenset(
    {
        "password",
        "passwd",
        "psksecret",
        "psksecret-remote",
        "secret",
        "secondary-secret",
        "tertiary-secret",
        "key",
        "authpasswd",
        "privpasswd",
        "auth-pwd",
        "auth-password",
        "ppk-secret",
        "private-key",
        "passphrase",
        "password2",
        "sso-password",
    }
)
#: Préfixe des valeurs chiffrées par FortiOS (``set password ENC <valeur>``).
ENCRYPTED_PREFIX: Final = "ENC"


def invert_mask(mask: str) -> str:
    """Inverse un masque IPv4 : masque FortiOS (bits à 1 comparés) ↔ masque générique du NIR.

    Raises:
        ValueError: masque invalide.
    """
    return str(ipaddress.IPv4Address(~int(ipaddress.IPv4Address(mask)) & 0xFFFFFFFF))
