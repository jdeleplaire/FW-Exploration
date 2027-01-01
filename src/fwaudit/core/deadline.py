"""Délai coopératif d'une analyse.

Le worker n'a aucun processus enfant à tuer : le code qui parcourt un fichier hostile appelle
:func:`check_deadline` à chaque élément et s'arrête de lui-même une fois le délai écoulé. Le
redémarrage du conteneur (limites mémoire et CPU) reste le dernier recours.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from fwaudit.core.errors import ValidationError

_LIMIT: ContextVar[float | None] = ContextVar("fwaudit_deadline", default=None)


@contextmanager
def deadline(seconds: float) -> Iterator[None]:
    """Borne à ``seconds`` la durée du bloc, pour le code qui appelle :func:`check_deadline`."""
    token = _LIMIT.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _LIMIT.reset(token)


def check_deadline() -> None:
    """Lève :class:`ValidationError` si le délai en cours est dépassé (sans effet hors délai)."""
    limit = _LIMIT.get()
    if limit is not None and time.monotonic() > limit:
        msg = "analyse interrompue : délai dépassé"
        raise ValidationError(msg)
