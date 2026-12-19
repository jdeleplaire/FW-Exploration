"""Jetons de session et jetons anti-CSRF.

Les sessions sont côté serveur (ADR-0002) : le cookie ne contient qu'un jeton aléatoire opaque ;
la base n'en stocke que l'empreinte SHA-256. Une fuite de la base ne permet donc pas de rejouer des
sessions.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

TOKEN_BYTES = 32


def new_token() -> str:
    """Génère un jeton aléatoire de 256 bits, encodé pour les URL."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def token_digest(token: str) -> str:
    """Empreinte SHA-256 (hexadécimale) d'un jeton, destinée au stockage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_match(expected: str, provided: str | None) -> bool:
    """Compare deux jetons en temps constant ; ``False`` si ``provided`` est absent."""
    if not provided:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))
