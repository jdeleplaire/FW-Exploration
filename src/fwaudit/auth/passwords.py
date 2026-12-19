"""Hachage des mots de passe avec Argon2id (via ``cryptography``, ADR-0002).

Les empreintes sont stockées au format PHC (``$argon2id$v=19$m=…,t=…,p=…$sel$empreinte``) : les
paramètres voyagent avec l'empreinte, ce qui permet de les renforcer plus tard et de rehacher
progressivement à la connexion (:func:`needs_rehash`).
"""

from __future__ import annotations

import os
import re

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# Paramètres : 64 Mio, 3 passes, 4 voies. Ce sont les valeurs du second profil recommandé par la
# RFC 9106 (§4) pour les environnements contraints en mémoire.
MEMORY_KIB = 65_536
ITERATIONS = 3
LANES = 4
SALT_BYTES = 16
HASH_BYTES = 32

_PHC_RE = re.compile(r"^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")

# Empreinte factice : vérifiée quand l'utilisateur n'existe pas, pour que le temps de réponse ne
# révèle pas l'existence d'un identifiant.
_DUMMY_HASH: str | None = None


def hash_password(password: str) -> str:
    """Calcule l'empreinte Argon2id (format PHC) d'un mot de passe.

    Args:
        password: Mot de passe en clair.

    Returns:
        L'empreinte au format PHC.
    """
    kdf = Argon2id(
        salt=os.urandom(SALT_BYTES),
        length=HASH_BYTES,
        iterations=ITERATIONS,
        lanes=LANES,
        memory_cost=MEMORY_KIB,
    )
    return kdf.derive_phc_encoded(password.encode("utf-8"))


def verify_password(password: str, encoded: str) -> bool:
    """Vérifie un mot de passe contre son empreinte PHC, en temps constant.

    Args:
        password: Mot de passe proposé.
        encoded: Empreinte stockée.

    Returns:
        ``True`` si le mot de passe correspond ; ``False`` sinon, y compris si l'empreinte est mal
        formée (jamais d'exception vers l'appelant).
    """
    if not _PHC_RE.match(encoded):
        return False
    try:
        Argon2id.verify_phc_encoded(password.encode("utf-8"), encoded)
    except InvalidKey:
        return False
    return True


def verify_dummy(password: str) -> None:
    """Effectue une vérification factice de même coût, pour un identifiant inconnu."""
    global _DUMMY_HASH  # noqa: PLW0603 - cache paresseux d'une valeur immuable
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("fwaudit-dummy-password")
    verify_password(password, _DUMMY_HASH)


def needs_rehash(encoded: str) -> bool:
    """Indique si l'empreinte utilise des paramètres plus faibles que les paramètres courants."""
    match = _PHC_RE.match(encoded)
    if match is None:
        return True
    memory, iterations, lanes = (int(group) for group in match.groups())
    return (memory, iterations, lanes) != (MEMORY_KIB, ITERATIONS, LANES)
