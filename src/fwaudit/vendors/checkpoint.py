"""Conventions Check Point partagées par le parseur, le renderer et l'audit (ADR-0017).

Deux formats sont pris en charge :

* la **politique**, au format JSON de la Management API (archive de l'outil d'export de paquet
  de politique ou réponses de l'API enregistrées) ;
* le **système Gaia**, texte de la commande ``show configuration`` (clish).

Les clés d'extension ``checkpoint.*`` portent ce que le NIR ne modélise pas ; elles permettent au
renderer de réécrire les objets, couches et règles tels qu'ils ont été lus.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable
from typing import Any, Final

from fwaudit.model.policy import SecurityRule

Json = dict[str, Any]

PARSER_NAME: Final = "checkpoint.management"
PARSER_VERSION: Final = "1.0.0"
GAIA_PARSER_NAME: Final = "checkpoint.gaia"
GAIA_PARSER_VERSION: Final = "1.0.0"

# --- Extensions --------------------------------------------------------------------------------
EXT_UID: Final = "checkpoint.uid"  # identifiant de l'objet ou de la règle dans la base
EXT_TYPE: Final = "checkpoint.type"  # type d'objet de la Management API
EXT_SETTINGS: Final = "checkpoint.settings"  # attributs non modélisés, conservés
EXT_PREDEFINED: Final = "checkpoint.predefined"  # objet fourni par Check Point
EXT_IMPLICIT: Final = "checkpoint.implicit"  # élément créé par l'analyse, absent du fichier
EXT_UNRESOLVED: Final = "checkpoint.unresolved"  # référence absente de l'export
EXT_REFERENCED: Final = "checkpoint.referenced"  # objet cité par une règle ou un autre élément
EXT_OPAQUE: Final = "checkpoint.opaque"  # objet dont le contenu n'est pas interprété
EXT_EXTRA_MEMBERS: Final = "checkpoint.extra_members"  # membres écartés (cycle, profondeur)
EXT_TIMES: Final = "checkpoint.times"  # plages horaires réunies dans une plage implicite
EXT_DOMAIN: Final = "checkpoint.domain"
EXT_ROLE: Final = "checkpoint.role"
EXT_GATEWAY: Final = "checkpoint.gateway"  # identifiant de la passerelle
EXT_PACKAGE: Final = "checkpoint.package"  # paquet de politique, tel que lu
EXT_LAYERS: Final = "checkpoint.layers"  # attributs des couches, par identifiant
EXT_PARENTS: Final = "checkpoint.parents"  # règles « Apply Layer » et emplacements de domaine
EXT_LAYER: Final = "checkpoint.layer"  # couche d'une règle ou d'une base de règles
EXT_COMPLEMENTARY: Final = "checkpoint.complementary_layer"  # 2e couche ordonnée et suivantes
EXT_POSITION: Final = "checkpoint.position"  # rang de la règle dans sa couche
EXT_SECTION: Final = "checkpoint.section"  # section : [identifiant, titre]
EXT_UNNAMED: Final = "checkpoint.unnamed"  # règle sans nom dans le fichier
EXT_ACTION: Final = "checkpoint.action"  # action sans équivalent exact dans le NIR
EXT_INLINE: Final = "checkpoint.inline"  # règles parentes d'une règle de couche en ligne
EXT_OWN: Final = "checkpoint.own"  # colonnes propres de la règle, avant intersection
EXT_DIGEST: Final = "checkpoint.digest"  # empreinte des colonnes calculées
EXT_UNREACHABLE: Final = "checkpoint.unreachable"  # intersection vide avec la règle parente
EXT_APPROXIMATED: Final = "checkpoint.approximated"  # critères non représentables dans le NIR
EXT_BLOCK: Final = "checkpoint.block"  # nature d'un bloc conservé (objet, règle, couche…)
EXT_LINE: Final = "checkpoint.line"  # Gaia : première ligne d'un bloc conservé
EXT_LINES: Final = "checkpoint.lines"  # Gaia : lignes comprises, [numéro, texte]
EXT_SYSTEM: Final = "checkpoint.system"  # vaut « gaia » pour une configuration système

ROLE_GATEWAY: Final = "gateway"
ROLE_MANAGEMENT: Final = "management"
ROLE_PACKAGE: Final = "policy-package"
SYSTEM_GAIA: Final = "gaia"

BLOCK_OBJECT: Final = "object"
BLOCK_RULE: Final = "rule"
BLOCK_LAYER: Final = "layer"
BLOCK_NAT: Final = "nat-rulebase"
BLOCK_PACKAGE: Final = "package"
BLOCK_OTHER: Final = "other"
# Clé sous laquelle l'export régénéré range les documents non interprétés.
PRESERVED_KEY: Final = "fwaudit-preserved"

# --- Vocabulaire de la Management API ----------------------------------------------------------
ANY: Final = "Any"
ORIGINAL: Final = "Original"
POLICY_TARGETS: Final = "Policy Targets"
APPLY_LAYER: Final = "Apply Layer"
ACCEPT: Final = "Accept"
DROP: Final = "Drop"
REJECT: Final = "Reject"
TRACK_NONE: Final = "None"
TRACK_LOG: Final = "Log"
DEFAULT_DOMAIN: Final = "SMC User"
PREDEFINED_DOMAIN: Final = "Check Point Data"

# Constantes du produit : désignées par leur nom, jamais conservées comme objets.
CONSTANT_TYPES: Final = frozenset({"CpmiAnyObject", "Global", "RulebaseAction", "Track"})

ACCESS_RULE: Final = "access-rule"
ACCESS_SECTION: Final = "access-section"
PLACE_HOLDER: Final = "place-holder"
NAT_RULE: Final = "nat-rule"
NAT_SECTION: Final = "nat-section"
ACCESS_TYPES: Final = frozenset({ACCESS_RULE, ACCESS_SECTION, PLACE_HOLDER})
NAT_TYPES: Final = frozenset({NAT_RULE, NAT_SECTION})
SECTION_TYPES: Final = frozenset({ACCESS_SECTION, NAT_SECTION})

GATEWAY_TYPES: Final = frozenset(
    {
        "simple-gateway",
        "simple-cluster",
        "lsm-gateway",
        "lsm-cluster",
        "CpmiGatewayPlain",
        "CpmiGatewayCluster",
        "CpmiVsClusterNetobj",
        "CpmiVsNetobj",
        "CpmiVsxClusterNetobj",
        "CpmiVsxNetobj",
    }
)
# Objets représentés par leur adresse principale.
HOST_TYPES: Final = GATEWAY_TYPES | {
    "host",
    "checkpoint-host",
    "cluster-member",
    "CpmiClusterMember",
    "CpmiHostCkp",
}
RANGE_TYPES: Final = frozenset({"address-range", "multicast-address-range"})
GROUP_TYPE: Final = "group"
EXCLUSION_TYPE: Final = "group-with-exclusion"
ADDRESS_TYPES: Final = (
    HOST_TYPES
    | RANGE_TYPES
    | {"network", "wildcard", "dns-domain", GROUP_TYPE, EXCLUSION_TYPE}
    | {"dynamic-object", "updatable-object", "data-center-object", "CpmiGatewayLink"}
)
ZONE_TYPE: Final = "security-zone"
ROLE_TYPE: Final = "access-role"
SERVICE_GROUP_TYPE: Final = "service-group"
SERVICE_PREFIX: Final = "service-"
PORT_SERVICES: Final = {"service-tcp": 6, "service-udp": 17, "service-sctp": 132}
ICMP_SERVICES: Final = {"service-icmp": 1, "service-icmp6": 58}
OTHER_SERVICE: Final = "service-other"
APPLICATION_TYPES: Final = frozenset(
    {"application-site", "application-site-category", "application-site-group"}
)
TIME_TYPES: Final = frozenset({"time", "time-group"})

# Attributs volatils ou propres à l'affichage, sans portée sur la politique : non conservés.
VOLATILE_KEYS: Final = frozenset(
    {"meta-info", "icon", "read-only", "available-actions", "hits", "validation-state"}
)
# Attributs dont la valeur est un secret, quel que soit l'objet qui les porte.
SECRET_KEYS: Final = {
    "password": "password",  # nosec B105 - nom de champ, pas une valeur
    "password-hash": "password_hash",
    "shared-secret": "shared_secret",
    "one-time-password": "sic_password",
    "secret": "shared_secret",  # nosec B105
    "pre-shared-secret": "psk",
    "private-key": "private_key",
    "community": "snmp_community",
    "privacy-password": "password",
    "authentication-password": "password",
}


# Champs du NIR calculés à partir des colonnes d'une règle.
CRITERIA: Final = (
    "enabled",
    "source_zones",
    "destination_zones",
    "sources",
    "destinations",
    "negate_source",
    "negate_destination",
    "users",
    "services",
    "applications",
    "schedule_id",
)


def derived_uid(*parts: str) -> str:
    """Identifiant déterministe au format UUID, pour un élément qui n'en a pas.

    Args:
        parts: éléments d'identité (couche et rang, domaine et nom, identifiant NIR…).
    """
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return str(uuid.UUID(digest[:32]))


def digest_of(value: object) -> str:
    """Empreinte courte d'une valeur JSON (détecte une modification depuis l'import)."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def criteria_digest(rule: SecurityRule) -> str:
    """Empreinte des critères d'une règle : révèle une modification faite depuis l'import."""
    return digest_of(rule.model_dump(mode="json", include=set(CRITERIA)))


def as_strings(value: object) -> list[str]:
    """Chaînes d'une liste JSON (vide si ``value`` n'en est pas une)."""
    return [str(item) for item in value] if isinstance(value, list) else []


def quote(text: str) -> str:
    """Valeur Gaia, entre guillemets si elle contient des blancs ou des guillemets."""
    if text and not any(char.isspace() or char in "\"'\\" for char in text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def join_words(words: Iterable[str]) -> str:
    """Commande Gaia à partir de ses mots."""
    return " ".join(quote(word) for word in words)
