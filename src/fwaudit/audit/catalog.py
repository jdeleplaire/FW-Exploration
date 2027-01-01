"""Catalogue des faits sur lesquels portent les conditions des règles, avec leur libellé.

Le chargeur refuse une règle qui cite un fait inconnu ou un opérateur incompatible avec son type :
une faute de frappe dans un pack ne passe jamais inaperçue. Un fait inconnu vaut ``None`` : la
comparaison est alors indéterminée, jamais fausse en silence.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum

from fwaudit.audit.rules import Subject
from fwaudit.model.services import ServiceSet


class FactType(StrEnum):
    """Type d'un fait, qui détermine les opérateurs permis."""

    BOOL = "bool"
    INT = "int"
    STR = "str"
    STRS = "strs"
    SERVICES = "services"
    EXTENSIONS = "extensions"


OPERATORS: Mapping[FactType, frozenset[str]] = {
    FactType.BOOL: frozenset({"is", "empty"}),
    FactType.INT: frozenset({"eq", "ne", "lt", "le", "gt", "ge", "empty"}),
    FactType.STR: frozenset({"eq", "ne", "in", "not_in", "empty"}),
    FactType.STRS: frozenset({"contains", "not_contains", "contains_any", "empty"}),
    FactType.SERVICES: frozenset({"overlaps", "empty"}),
    FactType.EXTENSIONS: frozenset({"has_key"}),
}

FactValue = bool | int | str | tuple[str, ...] | ServiceSet | Mapping[str, object] | None

_NAME = {"name": (FactType.STR, "Nom")}
_COMMON = {
    **_NAME,
    "extensions": (FactType.EXTENSIONS, "Attributs constructeur"),
    "tags": (FactType.STRS, "Étiquettes"),
}
_OBJECT = {
    **_COMMON,
    "origin": (FactType.STR, "Origine"),
    "referenced": (FactType.BOOL, "Objet utilisé"),
    "referenced_by_name": (FactType.BOOL, "Nom cité dans une partie non interprétée"),
    "is_group": (FactType.BOOL, "Groupe"),
    "duplicated": (FactType.BOOL, "Contenu identique à un autre objet"),
    "duplicate_of": (FactType.STR, "Objet identique"),
}
_FACTS: Mapping[Subject, Mapping[str, tuple[FactType, str]]] = {
    Subject.SECURITY_RULE: {
        **_COMMON,
        "enabled": (FactType.BOOL, "Règle active"),
        "action": (FactType.STR, "Action"),
        "position": (FactType.INT, "Rang d'évaluation"),
        "rulebase": (FactType.STR, "Base de règles"),
        "source_is_any": (FactType.BOOL, "Toute source"),
        "destination_is_any": (FactType.BOOL, "Toute destination"),
        "service_is_any": (FactType.BOOL, "Tout service"),
        "application_is_any": (FactType.BOOL, "Toute application"),
        "applications": (FactType.STRS, "Applications"),
        "user_is_any": (FactType.BOOL, "Tout utilisateur"),
        "source_zone_is_any": (FactType.BOOL, "Toute zone source"),
        "destination_zone_is_any": (FactType.BOOL, "Toute zone destination"),
        "negated": (FactType.BOOL, "Adresses exclues (négation)"),
        "logged": (FactType.BOOL, "Journalisation"),
        "log_at_end": (FactType.BOOL, "Journalisation en fin de session"),
        "has_comment": (FactType.BOOL, "Commentaire"),
        "has_profiles": (FactType.BOOL, "Profils de sécurité"),
        "has_schedule": (FactType.BOOL, "Plage horaire"),
        "expired": (FactType.BOOL, "Plage horaire expirée"),
        "services": (FactType.SERVICES, "Services"),
        "application_default": (FactType.BOOL, "Ports par défaut des applications"),
        "has_hits": (FactType.BOOL, "Compteur d'utilisation présent"),
        "hit_count": (FactType.INT, "Nombre de correspondances"),
        "shadowed": (FactType.BOOL, "Trafic déjà traité par des règles précédentes"),
        "shadowed_by": (FactType.STR, "Règles précédentes"),
        "shadow_doubt": (FactType.STR, "Critères non départagés"),
        "redundant": (FactType.BOOL, "Même action que les règles précédentes"),
    },
    Subject.RULEBASE: {
        **_COMMON,
        "implicit_action": (FactType.STR, "Action implicite"),
        "implicit_log": (FactType.BOOL, "Journalisation de l'action implicite"),
        "rule_count": (FactType.INT, "Nombre de règles"),
        "is_last": (FactType.BOOL, "Dernière base évaluée"),
        "ends_with_explicit_deny": (FactType.BOOL, "Rejet final explicite"),
        "final_deny_logged": (FactType.BOOL, "Rejet final journalisé"),
    },
    Subject.CONTEXT: {
        **_COMMON,
        "unparsed_count": (FactType.INT, "Blocs non reconnus"),
        "rulebase_count": (FactType.INT, "Nombre de bases de règles"),
        "has_admin_access": (FactType.BOOL, "Administration décrite"),
    },
    Subject.ADMIN_ACCESS: {
        **_COMMON,
        "global_settings": (FactType.BOOL, "Paramètres globaux décrits ici"),
        "ntp_count": (FactType.INT, "Serveurs NTP"),
        "syslog_count": (FactType.INT, "Serveurs de journalisation distants"),
        "aaa_count": (FactType.INT, "Serveurs d'authentification"),
        "has_banner": (FactType.BOOL, "Bannière de connexion"),
        "session_timeout": (FactType.INT, "Délai d'inactivité (minutes)"),
        "snmp_versions": (FactType.STRS, "Versions SNMP"),
        "local_account_count": (FactType.INT, "Comptes locaux"),
    },
    Subject.ADMIN_SERVICE: {
        **_NAME,
        "interface": (FactType.STR, "Interface"),
        "zone": (FactType.STR, "Zone"),
        "protocols": (FactType.STRS, "Protocoles d'administration"),
    },
    Subject.LOCAL_ACCOUNT: {
        **_NAME,
        "role": (FactType.STR, "Rôle"),
        "has_password": (FactType.BOOL, "Mot de passe local"),
    },
    Subject.ADDRESS_OBJECT: {**_OBJECT, "kind": (FactType.STR, "Nature")},
    Subject.SERVICE_OBJECT: {**_OBJECT, "protocol": (FactType.INT, "Protocole")},
    Subject.CRYPTO_PROFILE: {
        **_NAME,
        "protocol": (FactType.STR, "Usage"),
        "encryption": (FactType.STRS, "Chiffrement"),
        "authentication": (FactType.STRS, "Authentification"),
        "dh_groups": (FactType.STRS, "Groupes Diffie-Hellman"),
    },
}
CATALOG: Mapping[Subject, Mapping[str, FactType]] = {
    subject: {name: fact_type for name, (fact_type, _label) in facts.items()}
    for subject, facts in _FACTS.items()
}
LABELS: Mapping[Subject, Mapping[str, str]] = {
    subject: {name: label for name, (_type, label) in facts.items()}
    for subject, facts in _FACTS.items()
}
