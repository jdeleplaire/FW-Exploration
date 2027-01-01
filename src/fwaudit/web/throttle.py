"""Limitation des tentatives de connexion par adresse, en complément du verrouillage par compte.

Le verrouillage par compte n'arrête pas l'essai d'un même mot de passe sur beaucoup de comptes. Ce
compteur est en mémoire : l'application web est un processus unique, et un redémarrage ne fait que
le remettre à zéro. Derrière un relais, ou avec Docker rootless, tous les clients peuvent partager
une adresse : le seuil est donc large.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timedelta

from fwaudit.core.clock import Clock

MAX_FAILURES = 30
WINDOW = timedelta(minutes=10)
MAX_ADDRESSES = 10_000


class LoginThrottle:
    """Échecs récents par adresse, sur une fenêtre glissante.

    Args:
        clock: Horloge.
    """

    def __init__(self, clock: Clock) -> None:
        """Initialise un compteur vide."""
        self._clock = clock
        self._failures: OrderedDict[str, deque[datetime]] = OrderedDict()

    def blocked(self, address: str) -> bool:
        """Vrai si ``address`` a atteint le nombre d'échecs autorisé sur la fenêtre."""
        recent = self._failures.get(address)
        if recent is None:
            return False
        limit = self._clock.now() - WINDOW
        while recent and recent[0] <= limit:
            recent.popleft()
        if not recent:
            self._failures.pop(address, None)
        return len(recent) >= MAX_FAILURES

    def failed(self, address: str) -> None:
        """Compte un échec ; l'adresse la plus ancienne est oubliée au-delà de la capacité."""
        recent = self._failures.setdefault(address, deque(maxlen=MAX_FAILURES))
        recent.append(self._clock.now())
        self._failures.move_to_end(address)
        while len(self._failures) > MAX_ADDRESSES:
            self._failures.popitem(last=False)
