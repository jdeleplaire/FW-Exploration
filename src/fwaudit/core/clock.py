"""Abstraction de l'horloge.

Pourquoi : les règles de sécurité dépendent du temps (expiration de session, verrouillage, TOTP).
Injecter l'horloge rend ces règles testables de façon déterministe.
"""

from datetime import UTC, datetime, timedelta
from typing import Protocol


class Clock(Protocol):
    """Fournit l'instant courant, toujours en UTC et avec fuseau."""

    def now(self) -> datetime:
        """Retourne l'instant courant (UTC, *timezone-aware*)."""
        ...


class SystemClock:
    """Horloge réelle du système."""

    def now(self) -> datetime:
        """Retourne l'instant courant en UTC."""
        return datetime.now(UTC)


class FixedClock:
    """Horloge figée, avançable à la main ; destinée aux tests.

    Args:
        current: Instant initial (doit porter un fuseau horaire).
    """

    def __init__(self, current: datetime) -> None:
        """Initialise l'horloge à ``current``."""
        if current.tzinfo is None:
            msg = "FixedClock exige un datetime avec fuseau horaire"
            raise ValueError(msg)
        self.current = current

    def now(self) -> datetime:
        """Retourne l'instant figé."""
        return self.current

    def advance(self, seconds: float) -> None:
        """Avance l'horloge de ``seconds`` secondes."""
        self.current += timedelta(seconds=seconds)
