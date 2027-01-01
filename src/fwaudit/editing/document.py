"""Modèle neutre d'une copie de travail : celui de l'import, avec les règles de la copie."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from fwaudit.db.models import ConfigImportRow, ElementRow
from fwaudit.editing.layers import REMOVED, RULE
from fwaudit.model.policy import Stage

#: Nature d'un élément qu'une modification peut ajouter → liste du contexte.
_LISTS: Final = {
    "zone": "zones",
    "address": "addresses",
    "address_group": "address_groups",
    "service_group": "service_groups",
    "application": "applications",
    "user_group": "user_groups",
    "profile": "security_profiles",
    "url": "url_categories",
    "log": "log_profiles",
}


def current_document(session: Session, row: ConfigImportRow) -> dict[str, Any] | None:
    """Document d'un import, ou document de l'original portant les règles de la copie."""
    if row.base_id is None:
        return row.document
    base = session.get(ConfigImportRow, row.base_id)
    if base is None or base.document is None:
        return None
    rules = _rules(session, row.id)
    added = _added(session, row.id, base.id)
    devices = [
        {**device, "contexts": [_context(c, rules, added) for c in device["contexts"]]}
        for device in base.document["devices"]
    ]
    return {**base.document, "devices": devices}


def _rules(session: Session, copy_id: int) -> dict[str, list[dict[str, Any]]]:
    """Règles de la copie par contexte, dans l'ordre d'évaluation, règles par défaut exclues."""
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    stmt = (
        select(ElementRow.context_id, ElementRow.data)
        .where(
            ElementRow.import_id == copy_id,
            ElementRow.kind == RULE,
            ElementRow.stage != Stage.DEFAULT.value,
        )
        .order_by(ElementRow.seq)
    )
    for context_id, data in session.execute(stmt):
        found[str(context_id)].append(data)
    return found


def _added(
    session: Session, copy_id: int, base_id: int
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Éléments propres à la copie, par contexte et par liste."""
    original = aliased(ElementRow)
    found: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    stmt = (
        select(ElementRow.context_id, ElementRow.kind, ElementRow.data)
        .where(
            ElementRow.import_id == copy_id,
            ElementRow.kind.not_in((RULE, REMOVED)),
            ElementRow.element_id.not_in(
                select(original.element_id).where(original.import_id == base_id)
            ),
        )
        .order_by(ElementRow.seq)
    )
    for context_id, kind, data in session.execute(stmt):
        found[str(context_id), _LISTS[kind]].append(data)
    return found


def _context(
    context: dict[str, Any],
    rules: dict[str, list[dict[str, Any]]],
    added: dict[tuple[str, str], list[dict[str, Any]]],
) -> dict[str, Any]:
    """Contexte de la copie ; seules les listes concernées changent."""
    ident = context["id"]
    return {
        **context,
        **{
            name: [*context[name], *added[ident, name]]
            for name in _LISTS.values()
            if (ident, name) in added
        },
        "rulebases": [
            rulebase
            if rulebase["stage"] == Stage.DEFAULT.value
            else {**rulebase, "rules": rules.get(ident, [])}
            for rulebase in context["rulebases"]
        ],
    }
