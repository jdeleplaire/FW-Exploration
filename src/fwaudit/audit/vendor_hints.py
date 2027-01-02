"""Indications propres aux constructeurs utiles à l'audit générique.

Le NIR ne modélise pas l'**origine** d'un objet (défini par l'utilisateur, partagé, prédéfini par
le constructeur, créé à partir d'une adresse écrite en clair dans une règle…) ni les sémantiques
approchées. Ces informations figurent dans les extensions des parseurs ; ce module les traduit en
valeurs neutres, pour que les règles génériques (objets inutilisés, masquage) restent justes
sans lire elles-mêmes une extension constructeur.
"""

from __future__ import annotations

from collections.abc import Mapping

from fwaudit.vendors import paloalto

# Extension → origine neutre, par ordre de priorité.
_ORIGIN_FLAGS: tuple[tuple[str, str], ...] = (
    (paloalto.EXT_PREDEFINED, "predefined"),
    (paloalto.EXT_IMPLICIT, "implicit"),
    (paloalto.EXT_LITERAL, "literal"),
    (paloalto.EXT_UNRESOLVED, "unresolved"),
    # Objet poussé par une console centrale (Panorama) : son usage ne se juge pas sur un seul
    # pare-feu.
    (paloalto.EXT_PANORAMA, "inherited"),
)
_SHARED: tuple[tuple[str, object], ...] = ((paloalto.EXT_SCOPE, paloalto.SHARED),)
#: Origines dont l'objet appartient à l'équipement audité : son usage et ses doublons se jugent.
OWNED: frozenset[str] = frozenset({"user", "shared"})
# Extensions de provenance ou d'écriture, sans effet sur le contenu d'un objet.
_NEUTRAL_EXTENSIONS: frozenset[str] = frozenset(
    {paloalto.EXT_SCOPE, paloalto.EXT_ATTRIBUTES, paloalto.EXT_VALUE}
)
# Faits d'administration que le parseur ne renseigne pas encore : une liste vide dans le NIR n'y
# signifie pas « absent de la configuration », le fait vaut donc « inconnu ».
# Accès d'administration ne portant que les services d'interface (contextes secondaires) : les
# paramètres globaux (NTP, SNMP, comptes…) sont dans le premier contexte.
_SERVICES_ONLY: frozenset[str] = frozenset({paloalto.EXT_SERVICES_ONLY})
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


def is_console(extensions: Mapping[str, object]) -> bool:
    """Vrai pour la console centrale elle-même, et non un pare-feu."""
    return extensions.get(paloalto.EXT_ROLE) == paloalto.ROLE_PANORAMA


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


def distinguishing(extensions: Mapping[str, object]) -> dict[str, object]:
    """Attributs propres au constructeur qui peuvent distinguer deux objets de même contenu."""
    return {k: v for k, v in extensions.items() if k not in _NEUTRAL_EXTENSIONS}


def centrally_described(extensions: Mapping[str, object]) -> bool:
    """Vrai si l'équipement n'est connu que par l'export d'une console centrale.

    Ses réglages locaux n'y figurent pas : un paramètre absent y est inconnu.
    """
    managed = extensions.get(paloalto.EXT_ROLE) == paloalto.ROLE_MANAGED
    return managed and not extensions.get(paloalto.EXT_LOCAL_CONFIG)


def never_ends(recurrence: str | None) -> bool:
    """Vrai si la plage horaire se répète sans date de fin."""
    return recurrence is not None and "<recurring" in recurrence


def unmodeled_admin_facts(parser: str) -> frozenset[str]:
    """Faits d'administration non renseignés par le parseur ``parser`` (valeur inconnue)."""
    return _UNMODELED_ADMIN.get(parser, frozenset())


def services_only(extensions: Mapping[str, object]) -> bool:
    """Vrai si l'accès d'administration ne porte que les services d'interface."""
    return any(extensions.get(key) for key in _SERVICES_ONLY)
