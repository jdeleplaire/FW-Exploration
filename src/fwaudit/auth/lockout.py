"""Verrouillage progressif des comptes après des échecs d'authentification.

Principe : les premiers échecs sont tolérés (fautes de frappe) ; au-delà, le compte est verrouillé
pour une durée qui double à chaque nouvel échec, avec un plafond. Le verrouillage est temporaire
pour ne pas offrir un déni de service permanent contre un compte connu ; un administrateur peut
le lever.
"""

from __future__ import annotations

from datetime import datetime, timedelta

FREE_ATTEMPTS = 5
BASE_DELAY_SECONDS = 30
MAX_DELAY_SECONDS = 3_600


def lock_delay(failed_attempts: int) -> timedelta | None:
    """Durée de verrouillage après ``failed_attempts`` échecs consécutifs.

    Args:
        failed_attempts: Nombre d'échecs consécutifs, y compris celui qui vient d'avoir lieu.

    Returns:
        La durée de verrouillage, ou ``None`` si le compte ne doit pas être verrouillé.

    Example:
        >>> lock_delay(5) is None, lock_delay(6), lock_delay(7)
        (True, datetime.timedelta(seconds=30), datetime.timedelta(seconds=60))
    """
    excess = failed_attempts - FREE_ATTEMPTS
    if excess <= 0:
        return None
    seconds = min(BASE_DELAY_SECONDS * 2 ** (excess - 1), MAX_DELAY_SECONDS)
    return timedelta(seconds=seconds)


def is_locked(locked_until: datetime | None, now: datetime) -> bool:
    """Indique si un compte est verrouillé à l'instant ``now``."""
    return locked_until is not None and now < locked_until
