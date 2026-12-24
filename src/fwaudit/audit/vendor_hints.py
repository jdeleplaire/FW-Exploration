"""Indications propres aux constructeurs utiles à l'audit générique.

Le NIR ne modélise pas l'**origine** d'un objet (défini par l'utilisateur, partagé, prédéfini par
le constructeur, créé à partir d'une adresse écrite en clair dans une règle…) ni les sémantiques
approchées. Ces informations figurent dans les extensions des parseurs ; ce module les traduit en
valeurs neutres, pour que les règles génériques (objets inutilisés, masquage) restent justes
sans lire elles-mêmes une extension constructeur.
"""

from __future__ import annotations

from collections.abc import Mapping

from fwaudit.vendors import checkpoint, cisco, fortinet, juniper, paloalto

# Extension → origine neutre, par ordre de priorité.
_ORIGIN_FLAGS: tuple[tuple[str, str], ...] = (
    (paloalto.EXT_PREDEFINED, "predefined"),
    (paloalto.EXT_IMPLICIT, "implicit"),
    (paloalto.EXT_LITERAL, "literal"),
    (paloalto.EXT_UNRESOLVED, "unresolved"),
    # Objet poussé par une console centrale (Panorama) : son usage ne se juge pas sur un seul
    # pare-feu (ADR-0015).
    (paloalto.EXT_PANORAMA, "inherited"),
    # FortiOS (ADR-0016) : objets par défaut, éléments implicites (zone d'interface, adresse
    # interne d'une IP virtuelle, protocole d'un service composite) et noms non résolus.
    (fortinet.EXT_PREDEFINED, "predefined"),
    (fortinet.EXT_IMPLICIT, "implicit"),
    (fortinet.EXT_UNRESOLVED, "unresolved"),
    # Check Point (ADR-0017).
    (checkpoint.EXT_PREDEFINED, "predefined"),
    (checkpoint.EXT_IMPLICIT, "implicit"),
    (checkpoint.EXT_UNRESOLVED, "unresolved"),
    # Cité hors du contexte (« Install On », règle parente, couche ou base non analysée) : son
    # usage ne se juge pas sur les seules règles du contexte.
    (checkpoint.EXT_REFERENCED, "inherited"),
    # Cisco (ADR-0018) : « cité » par une commande conservée sans être analysée (VPN, inspection).
    (cisco.EXT_IMPLICIT, "implicit"),
    (cisco.EXT_UNRESOLVED, "unresolved"),
    (cisco.EXT_REFERENCED, "inherited"),
    # Junos (ADR-0019) : applications et adresses prédéfinies, valeurs écrites en clair.
    (juniper.EXT_PREDEFINED, "predefined"),
    (juniper.EXT_IMPLICIT, "implicit"),
    (juniper.EXT_UNRESOLVED, "unresolved"),
    (juniper.EXT_REFERENCED, "inherited"),
)
_SHARED: tuple[tuple[str, object], ...] = ((paloalto.EXT_SCOPE, paloalto.SHARED),)
# Extensions signalant que les services du NIR ne sont qu'une approximation.
_APPROXIMATE_SERVICES: frozenset[str] = frozenset(
    {
        paloalto.EXT_SERVICE,
        checkpoint.EXT_APPROXIMATED,
        cisco.EXT_APPROXIMATED,
        juniper.EXT_APPROXIMATED,
    }
)
# Faits d'administration que le parseur ne renseigne pas encore : une liste vide dans le NIR n'y
# signifie pas « absent de la configuration », le fait vaut donc « inconnu ».
# Accès d'administration ne portant que les services d'interface (contextes secondaires) : les
# paramètres globaux (NTP, SNMP, comptes…) sont dans le premier contexte.
_SERVICES_ONLY: frozenset[str] = frozenset(
    {paloalto.EXT_SERVICES_ONLY, fortinet.EXT_SERVICES_ONLY, juniper.EXT_SERVICES_ONLY}
)
GLOBAL_ADMIN_FACTS: frozenset[str] = frozenset(
    {
        "ntp_count",
        "syslog_count",
        "aaa_count",
        "has_banner",
        "session_timeout",
        "snmp_versions",
        "local_account_count",
    }
)
_UNMODELED_ADMIN: dict[str, frozenset[str]] = {
    paloalto.PARSER_NAME: frozenset({"syslog_count", "aaa_count"}),
    paloalto.PANORAMA_PARSER_NAME: frozenset({"syslog_count", "aaa_count"}),
}


def origin(extensions: Mapping[str, object]) -> str:
    """Origine neutre d'un objet.

    Valeurs : ``predefined``, ``implicit``, ``literal``, ``unresolved``, ``inherited``,
    ``shared`` ou ``user``.
    """
    for key, value in _ORIGIN_FLAGS:
        if extensions.get(key):
            return value
    if any(extensions.get(key) == value for key, value in _SHARED):
        return "shared"
    return "user"


def service_approximated(extensions: Mapping[str, object]) -> bool:
    """Vrai si les services de la règle ne sont qu'une approximation (``application-default``)."""
    return any(key in extensions for key in _APPROXIMATE_SERVICES)


def complementary(extensions: Mapping[str, object]) -> bool:
    """Vrai pour une couche ordonnée qui ne voit que le trafic déjà accepté par une autre.

    « Tout accepter » y est l'usage normal (contrôle applicatif) : les contrôles sur l'étendue
    des règles et le rejet final ne portent que sur la première couche.
    """
    return bool(extensions.get(checkpoint.EXT_COMPLEMENTARY))


def continues(extensions: Mapping[str, object]) -> bool:
    """Vrai si une autre base évalue le trafic que celle-ci ne retient pas.

    Sur un ASA, l'access-list globale suit celle d'une interface : c'est elle qui se termine par
    le rejet final.
    """
    return bool(extensions.get(cisco.EXT_FALLS_THROUGH))


def shared_admin_facts(extensions: Mapping[str, object]) -> frozenset[str]:
    """Faits d'administration réglés hors du contexte (contexte système d'un ASA)."""
    return frozenset({"ntp_count"} if extensions.get(cisco.EXT_SHARED_ADMIN) else ())


def unmodeled_admin_facts(parser: str) -> frozenset[str]:
    """Faits d'administration non renseignés par le parseur ``parser`` (valeur inconnue)."""
    return _UNMODELED_ADMIN.get(parser, frozenset())


def services_only(extensions: Mapping[str, object]) -> bool:
    """Vrai si l'accès d'administration ne porte que les services d'interface."""
    return any(extensions.get(key) for key in _SERVICES_ONLY)
