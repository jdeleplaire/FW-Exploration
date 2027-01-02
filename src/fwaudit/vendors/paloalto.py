"""Constantes PAN-OS partagées par le parseur et le renderer.

Les clés d'extension sont toutes préfixées ``paloalto.`` (espace de noms imposé par le NIR).
"""

from __future__ import annotations

from typing import Final

from fwaudit.model.policy import Action

PARSER_NAME: Final = "paloalto.panos"
PARSER_VERSION: Final = "2.0.0"

# --- Clés d'extension ---------------------------------------------------------------------------
EXT_SCOPE: Final = "paloalto.scope"  # "shared" pour un objet défini dans <shared>
EXT_LITERAL: Final = "paloalto.literal"  # adresse écrite en clair dans une règle
EXT_UNRESOLVED: Final = "paloalto.unresolved"  # nom non défini localement (EDL, région…)
EXT_PREDEFINED: Final = "paloalto.predefined"  # objet prédéfini par PAN-OS, jamais rendu
EXT_IMPLICIT: Final = "paloalto.implicit"  # élément créé à partir d'une référence
EXT_ACTION: Final = "paloalto.action"  # action d'origine si elle diffère de l'action NIR
EXT_SERVICE: Final = "paloalto.service"  # "application-default"
EXT_LOG_END_DEFAULT: Final = "paloalto.log_end_default"  # <log-end> absent (défaut PAN-OS)
EXT_ATTRIBUTES: Final = "paloalto.attributes"  # attributs XML autres que name (ex. uuid)
EXT_PATH: Final = "paloalto.path"  # chemin structuré d'un bloc non analysé
EXT_POSITION: Final = "paloalto.position"  # rang d'une entrée parmi ses sœurs (ordre conservé)
EXT_VALUE: Final = "paloalto.value"  # valeur d'origine quand le NIR la normalise
EXT_MODE: Final = "paloalto.mode"  # mode d'interface (layer3, layer2, virtual-wire…)
EXT_IF_TYPE: Final = "paloalto.interface_type"  # ethernet, loopback, tunnel, vlan…
EXT_PARENT: Final = "paloalto.parent"  # interface parente d'une sous-interface
EXT_UNIT_TAG: Final = "paloalto.vlan_tag"  # étiquette 802.1Q d'une sous-interface
EXT_MGMT_PROFILE: Final = "paloalto.management_profile"
EXT_ZONE_TYPE: Final = "paloalto.zone_type"
EXT_VIRTUAL_ROUTER: Final = "paloalto.virtual_router"
EXT_FAMILY: Final = "paloalto.family"  # "ip" ou "ipv6" pour une route
EXT_DEVICE_ENTRY: Final = "paloalto.device_entry"  # nom de devices/entry
EXT_CONFIG_ATTRIBUTES: Final = "paloalto.config_attributes"
EXT_HOSTNAME: Final = "paloalto.hostname"  # présence de deviceconfig/system/hostname
EXT_IMPORT: Final = "paloalto.import_interfaces"  # le vsys déclare <import><network>
EXT_NAT_SERVICE: Final = "paloalto.nat_service"  # valeur d'origine de <service> en NAT
EXT_NAT_SOURCE: Final = "paloalto.source_translation"  # forme de traduction source
EXT_BIDIRECTIONAL: Final = "paloalto.bi_directional"
EXT_RECURRENCE_XML: Final = "paloalto.schedule_xml"
EXT_ROLE_PROFILE: Final = "paloalto.role_profile"
EXT_OVERRIDDEN: Final = "paloalto.overridden"  # règle par défaut redéfinie
EXT_SERVICES_ONLY: Final = "paloalto.services_only"  # accès d'admin réduit aux services

# --- Archive tech-support ---------------------------------------------------------------
TECHSUPPORT_PARSER_NAME: Final = "paloalto.techsupport"
TECHSUPPORT_PARSER_VERSION: Final = "1.1.0"

# --- Panorama --------------------------------------------------------------------------
PANORAMA_PARSER_NAME: Final = "paloalto.panorama"
PANORAMA_PARSER_VERSION: Final = "2.2.0"
EXT_PANORAMA: Final = "paloalto.panorama"  # objet ou règle poussé par Panorama
EXT_DEVICE_GROUP: Final = "paloalto.device_group"  # device group d'origine
EXT_RULEBASE_STAGE: Final = "paloalto.rulebase_stage"  # "pre" ou "post"
EXT_TARGETED: Final = "paloalto.targeted"  # règle limitée à certains pare-feu gérés
EXT_ROLE: Final = "paloalto.role"  # "panorama" ou "managed-firewall"
EXT_SERIAL: Final = "paloalto.serial"  # numéro de série d'un pare-feu géré
EXT_TEMPLATE_STACK: Final = "paloalto.template_stack"  # pile (ou template) appliquée
EXT_LOCAL_CONFIG: Final = "paloalto.local_config"  # configuration propre du pare-feu lue
ROLE_PANORAMA: Final = "panorama"
ROLE_MANAGED: Final = "managed-firewall"
DEVICE_GROUP: Final = "device-group"

#: Espaces de noms des objets conservés avec leur contenu.
SPACE_APPLICATION: Final = "application"
SPACE_EXTERNAL: Final = "external"
SPACE_LOG: Final = "log"
SPACE_PROFILE: Final = "profile"
SPACE_URL: Final = "url"
PROFILE_GROUP: Final = "group"
#: Types de profils qu'une règle peut citer, hors groupe.
PROFILE_TYPES: Final = (
    "virus",
    "spyware",
    "vulnerability",
    "url-filtering",
    "file-blocking",
    "data-filtering",
    "wildfire-analysis",
)
#: Listes externes livrées avec PAN-OS (préfixe de leur nom).
PREDEFINED_LIST_PREFIX: Final = "panw-"
#: Profils de sécurité livrés avec PAN-OS, absents de la configuration.
PREDEFINED_PROFILES: Final = frozenset(
    {"default", "strict", "basic file blocking", "strict file blocking"}
)

SHARED: Final = "shared"
ANY: Final = "any"
APPLICATION_DEFAULT: Final = "application-default"
YES: Final = "yes"
NO: Final = "no"

#: Actions PAN-OS vers le NIR ; l'action d'origine est conservée si elle n'est pas canonique.
ACTIONS: Final[dict[str, Action]] = {
    "allow": Action.ALLOW,
    "deny": Action.DENY,
    "drop": Action.DENY,
    "reset-client": Action.REJECT,
    "reset-server": Action.REJECT,
    "reset-both": Action.REJECT,
}
#: Action PAN-OS écrite par défaut pour chaque action NIR.
CANONICAL_ACTIONS: Final[dict[Action, str]] = {
    Action.ALLOW: "allow",
    Action.DENY: "deny",
    Action.REJECT: "reset-both",
}

#: Services prédéfinis documentés par PAN-OS (protocole, ports destination).
#: Source : guide d'administration PAN-OS, objets « service-http » et « service-https ».
PREDEFINED_SERVICES: Final[dict[str, tuple[int, tuple[tuple[int, int], ...]]]] = {
    "service-http": (6, ((80, 80), (8080, 8080))),
    "service-https": (6, ((443, 443),)),
}

#: Protocoles de service PAN-OS (balise sous <protocol>) et numéros IANA.
SERVICE_PROTOCOLS: Final[dict[str, int]] = {"tcp": 6, "udp": 17, "sctp": 132}

#: Types d'interfaces analysés sous network/interface.
INTERFACE_TYPES: Final = ("ethernet", "aggregate-ethernet")
UNIT_ONLY_TYPES: Final = ("loopback", "tunnel", "vlan")
#: Modes d'interface physique.
INTERFACE_MODES: Final = ("layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror")
#: Types de zones (balise sous zone/entry/network).
ZONE_TYPES: Final = ("layer3", "layer2", "virtual-wire", "tap", "tunnel", "external")
#: Services d'un profil de gestion d'interface (network/profiles/interface-management-profile).
MGMT_PROTOCOLS: Final = (
    "https",
    "http",
    "ssh",
    "telnet",
    "ping",
    "snmp",
    "response-pages",
    "userid-service",
)
