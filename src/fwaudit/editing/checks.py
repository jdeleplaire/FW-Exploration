"""Contrôle d'une règle saisie : ce que PAN-OS refuserait, ou qui ne s'écrirait pas en commande.

Seules les valeurs nouvelles sont contrôlées : une règle importée peut en porter d'inhabituelles, et
les garder n'empêche pas de modifier le reste.
"""

from __future__ import annotations

import re
from typing import Final

from fwaudit.core.errors import ValidationError
from fwaudit.model.draft import ANY_NAME, RuleDraft
from fwaudit.renderers.paloalto.commands import writable
from fwaudit.vendors.paloalto import ACTIONS, ANY, APPLICATION_DEFAULT, PROFILE_GROUP, PROFILE_TYPES

#: Limites documentées dans l'aide de PAN-OS pour une règle de sécurité.
_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$")
COMMENT_MAX: Final = 1024
VALUE_MAX: Final = 255
LIST_MAX: Final = 1000
_LISTS: Final = {
    "source_zones": "zones source",
    "destination_zones": "zones destination",
    "sources": "sources",
    "destinations": "destinations",
    "users": "utilisateurs",
    "applications": "applications",
    "services": "services",
    "url_categories": "catégories d'URL",
    "source_hip": "états du poste source",
    "destination_hip": "états du poste destination",
    "profiles": "profils de sécurité",
    "tags": "étiquettes",
}


def check_draft(draft: RuleDraft, before: RuleDraft | None) -> None:
    """Contrôle ce qui change entre ``before`` et ``draft``.

    Raises:
        ValidationError: première valeur refusée.
    """
    changed = set(RuleDraft.model_fields) if before is None else set(before.differences(draft))
    if "name" in changed and (not _NAME.match(draft.name) or draft.name != draft.name.rstrip()):
        raise ValidationError(
            "Nom de règle : 63 caractères au plus, lettres sans accent, chiffres, espaces, points, "
            "tirets et soulignés, en commençant par une lettre ou un chiffre."
        )
    if "action" in changed and draft.action not in ACTIONS:
        raise ValidationError("Action inconnue.")
    for field in _LISTS.keys() & changed:
        _check_list(field, getattr(draft, field), getattr(before, field) if before else ())
    for value, limit, label in (
        (draft.comment if "comment" in changed else None, COMMENT_MAX, "Commentaire"),
        (draft.log_profile if "log_profile" in changed else None, VALUE_MAX, "Profil de log"),
        (draft.schedule if "schedule" in changed else None, VALUE_MAX, "Plage horaire"),
    ):
        if value is not None:
            _check_value(value, limit, label)
    _check_meaning(draft, changed)


def _check_value(value: str, limit: int, label: str) -> None:
    if len(value) > limit:
        raise ValidationError(f"{label} : {limit} caractères au plus.")
    if not writable(value):
        raise ValidationError(
            f"{label} : caractère refusé (retour à la ligne, guillemet, « ? », caractère invisible "
            "ou barre oblique inverse finale), car il ne peut pas figurer dans une commande."
        )


def _check_list(field: str, values: tuple[str, ...], before: tuple[str, ...]) -> None:
    label = _LISTS[field].capitalize()
    if len(values) > LIST_MAX:
        raise ValidationError(f"{label} : {LIST_MAX} valeurs au plus.")
    if len(set(values)) != len(values):
        raise ValidationError(f"{label} : valeur en double.")
    alone = {ANY, APPLICATION_DEFAULT} if field == "services" else {ANY}
    if len(values) > 1 and alone & set(values):
        raise ValidationError(f"{label} : « any » et « application-default » s'emploient seuls.")
    for value in values:
        if value not in before:
            _check_value(value, VALUE_MAX, label)


def _check_meaning(draft: RuleDraft, changed: set[str]) -> None:
    """Refuse les combinaisons sans effet ou refusées par l'équipement."""
    for values, negated, label in (
        ("sources", "negate_source", "source"),
        ("destinations", "negate_destination", "destination"),
    ):
        whole = getattr(draft, values) == ANY_NAME
        if whole and getattr(draft, negated) and {values, negated} & changed:
            raise ValidationError(f"Négation : la {label} ne peut pas être « any ».")
    if "profiles" in changed:
        kinds = [profile.partition("/")[0] for profile in draft.profiles]
        if any("/" not in p or p.endswith("/") for p in draft.profiles) or not set(kinds) <= {
            PROFILE_GROUP,
            *PROFILE_TYPES,
        }:
            raise ValidationError(
                f"Profils de sécurité : écrire « type/nom », type parmi {PROFILE_GROUP}, "
                f"{', '.join(PROFILE_TYPES)}."
            )
        if len(set(kinds)) != len(kinds) or (PROFILE_GROUP in kinds and len(kinds) > 1):
            raise ValidationError(
                "Profils de sécurité : un profil par type, ou un seul groupe de profils."
            )
