"""Filtres enregistrés : propres à chaque utilisateur, réutilisables dans tous ses projets."""

from __future__ import annotations

from typing import Final

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwaudit.core.clock import Clock
from fwaudit.core.errors import NotFoundError, ValidationError
from fwaudit.db.models import SavedFilterRow
from fwaudit.explore.query import Criteria
from fwaudit.explore.views import View

NAME_MAX: Final = 80
MAX_PER_USER: Final = 200


class SavedFilters:
    """Filtres enregistrés d'un utilisateur ; ceux des autres sont « introuvables ».

    Args:
        session: session de base de la requête.
        clock: horloge.
        user_id: propriétaire.
    """

    def __init__(self, session: Session, clock: Clock, user_id: int) -> None:
        """Mémorise la session, l'horloge et le propriétaire."""
        self._db = session
        self._clock = clock
        self._user = user_id

    def for_view(self, view: View) -> list[SavedFilterRow]:
        """Filtres de la vue, par nom."""
        stmt = (
            select(SavedFilterRow)
            .where(SavedFilterRow.user_id == self._user, SavedFilterRow.view == view.key)
            .order_by(func.lower(SavedFilterRow.name))
        )
        return list(self._db.scalars(stmt))

    def save(self, view: View, name: str, criteria: Criteria) -> SavedFilterRow:
        """Enregistre un filtre ; un nom déjà pris dans la vue est remplacé.

        Raises:
            ValidationError: nom absent ou trop long, filtre vide, ou trop de filtres.
        """
        name = " ".join(name.split())
        if not name or len(name) > NAME_MAX:
            msg = f"Nom du filtre attendu ({NAME_MAX} caractères au plus)."
            raise ValidationError(msg)
        params = criteria.params()
        if not params:
            raise ValidationError("Aucun filtre à enregistrer.")
        row = self._db.scalar(
            select(SavedFilterRow).where(
                SavedFilterRow.user_id == self._user,
                SavedFilterRow.view == view.key,
                SavedFilterRow.name == name,
            )
        )
        if row is None:
            self._check_quota()
            row = SavedFilterRow(user_id=self._user, view=view.key, name=name)
            self._db.add(row)
        row.params = params
        row.updated_at = self._clock.now()
        self._db.flush()
        return row

    def delete(self, filter_id: int) -> str:
        """Supprime un filtre ; retourne la clé de sa vue.

        Raises:
            NotFoundError: filtre inexistant ou d'un autre utilisateur.
        """
        row = self._db.get(SavedFilterRow, filter_id)
        if row is None or row.user_id != self._user:
            raise NotFoundError(f"filter:{filter_id}")
        view = row.view
        self._db.delete(row)
        self._db.flush()
        return view

    def _check_quota(self) -> None:
        stmt = (
            select(func.count())
            .select_from(SavedFilterRow)
            .where(SavedFilterRow.user_id == self._user)
        )
        if (self._db.scalar(stmt) or 0) >= MAX_PER_USER:
            msg = f"Trop de filtres enregistrés ({MAX_PER_USER} au plus)."
            raise ValidationError(msg)
