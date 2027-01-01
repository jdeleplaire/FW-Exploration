"""Formulaire d'une règle : champs texte ↔ règle par noms.

Une liste s'écrit à raison d'une valeur par ligne. Un texte laissé tel qu'affiché garde la valeur
d'origine, même si l'affichage la masque (secret) ou si une saisie ne saurait la reproduire.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from fwaudit.core.errors import ValidationError
from fwaudit.explore.present import mask
from fwaudit.model.draft import ANY_NAME, RuleDraft
from fwaudit.model.policy import RuleType

LISTS: Final = (
    "source_zones",
    "sources",
    "users",
    "source_hip",
    "destination_zones",
    "destinations",
    "destination_hip",
    "applications",
    "services",
    "url_categories",
    "profiles",
    "tags",
)
FLAGS: Final = ("enabled", "negate_source", "negate_destination", "log_start", "log_end")
#: Listes dont l'absence de valeur ne vaut pas « any ».
_EMPTY: Final = frozenset({"source_hip", "destination_hip", "profiles", "tags"})
_OPTIONAL: Final = ("log_profile", "schedule", "comment")

NEW_RULE: Final = RuleDraft(name="", action="deny")


def values(draft: RuleDraft) -> dict[str, Any]:
    """Valeurs du formulaire pour une règle."""
    return {
        **{name: _text(getattr(draft, name)) for name in LISTS},
        **{name: getattr(draft, name) for name in FLAGS},
        **{name: mask(getattr(draft, name) or "") for name in _OPTIONAL},
        "name": mask(draft.name),
        "action": draft.action,
        "rule_type": draft.rule_type.value,
    }


def _text(items: tuple[str, ...]) -> str:
    return "\n".join(mask(item) for item in items)


def _clean(text: str) -> str:
    return text.replace("\r\n", "\n").strip()


def read(form: Mapping[str, Any], current: RuleDraft) -> RuleDraft:
    """Règle saisie, à partir de la règle affichée.

    Raises:
        ValidationError: portée inconnue.
    """
    shown = values(current)
    change: dict[str, Any] = {name: bool(form.get(name)) for name in FLAGS}
    change["action"] = str(form.get("action", ""))
    try:
        change["rule_type"] = RuleType(str(form.get("rule_type", "")))
    except ValueError:
        raise ValidationError("Portée de règle inconnue.") from None
    for name in LISTS:
        text = _clean(str(form.get(name, "")))
        if text != _clean(shown[name]):
            change[name] = _list(text, getattr(current, name)) or (
                () if name in _EMPTY else ANY_NAME
            )
    for name in ("name", *_OPTIONAL):
        text = _clean(str(form.get(name, "")))
        if text != _clean(shown[name]):
            change[name] = text if name == "name" else text or None
    return current.model_copy(update=change)


def _list(text: str, original: tuple[str, ...]) -> tuple[str, ...]:
    """Une valeur par ligne ; une ligne inchangée garde la valeur d'origine."""
    known = {_clean(mask(item)): item for item in original}
    lines = (line.strip() for line in text.split("\n"))
    return tuple(known.get(line, line) for line in lines if line)
