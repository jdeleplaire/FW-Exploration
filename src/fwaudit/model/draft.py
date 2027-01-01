"""Règle de sécurité décrite par des noms, comme un administrateur la lit et l'écrit.

Une modification porte sur cette forme : elle vaut pour tous les contextes qui partagent la règle
(une règle Panorama est présente dans chaque pare-feu), alors que les identifiants du NIR sont
propres à un contexte.
"""

from __future__ import annotations

from typing import Final

from fwaudit.model.base import NirModel
from fwaudit.model.policy import RuleType

ANY_NAME: Final = ("any",)


class RuleDraft(NirModel):
    """Règle par noms. Une liste qui vaut « any » est écrite ``("any",)``.

    Attributes:
        name: nom.
        enabled: règle active.
        action: action, telle que l'équipement la nomme.
        source_zones: zones source.
        destination_zones: zones destination.
        sources: adresses source.
        negate_source: négation des sources.
        destinations: adresses destination.
        negate_destination: négation des destinations.
        users: utilisateurs et groupes.
        applications: applications.
        services: services, ou la seule valeur ``application-default``.
        url_categories: catégories d'URL.
        source_hip: profils d'état du poste source (vide : tous).
        destination_hip: profils d'état du poste destination (vide : tous).
        profiles: profils de sécurité, ``type/nom`` (``group/nom`` pour un groupe).
        log_start: journalisation à l'ouverture.
        log_end: journalisation à la fermeture.
        log_profile: profil de transfert des logs.
        schedule: plage horaire.
        rule_type: trafic intra-zone, inter-zones ou les deux.
        tags: étiquettes.
        comment: description.
    """

    name: str
    enabled: bool = True
    action: str
    source_zones: tuple[str, ...] = ANY_NAME
    destination_zones: tuple[str, ...] = ANY_NAME
    sources: tuple[str, ...] = ANY_NAME
    negate_source: bool = False
    destinations: tuple[str, ...] = ANY_NAME
    negate_destination: bool = False
    users: tuple[str, ...] = ANY_NAME
    applications: tuple[str, ...] = ANY_NAME
    services: tuple[str, ...] = ANY_NAME
    url_categories: tuple[str, ...] = ANY_NAME
    source_hip: tuple[str, ...] = ()
    destination_hip: tuple[str, ...] = ()
    profiles: tuple[str, ...] = ()
    log_start: bool = False
    log_end: bool = True
    log_profile: str | None = None
    schedule: str | None = None
    rule_type: RuleType = RuleType.UNIVERSAL
    tags: tuple[str, ...] = ()
    comment: str | None = None

    def differences(self, other: RuleDraft) -> list[str]:
        """Champs dont la valeur diffère, l'ordre d'une liste ne comptant pas."""
        return [
            name
            for name in type(self).model_fields
            if _comparable(getattr(self, name)) != _comparable(getattr(other, name))
        ]


def _comparable(value: object) -> object:
    return frozenset(value) if isinstance(value, tuple) else value


#: Critères qui décident du trafic couvert : les modifier rend caduc le compteur d'utilisation.
MATCH_FIELDS: Final = frozenset(
    {
        "source_zones",
        "destination_zones",
        "sources",
        "negate_source",
        "destinations",
        "negate_destination",
        "users",
        "applications",
        "services",
        "url_categories",
        "source_hip",
        "destination_hip",
        "schedule",
        "rule_type",
    }
)
