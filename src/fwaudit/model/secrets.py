"""Empreintes et marqueurs de secrets (ADR-0004 §6).

Un secret de configuration (hash de mot de passe, PSK, communauté SNMP) n'entre jamais en clair
dans le NIR : il devient un :class:`~fwaudit.model.objects.SecretRef` portant une empreinte
HMAC-SHA256 tronquée, calculée avec une clé dérivée de la clé maîtresse. Sans cette clé,
l'empreinte ne permet pas d'éprouver un secret faible par force brute.

Un renderer qui doit écrire un secret dont il n'a pas la valeur émet un **marqueur** explicite ;
un parseur qui relit ce marqueur reconstitue le même ``SecretRef`` (aller-retour équivalent).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Final

from fwaudit.model.objects import SecretRef

FINGERPRINT_LENGTH: Final = 16
MARKER_PREFIX: Final = "FWAUDIT-SECRET-REF:"
_MARKER_RE: Final = re.compile(r"^FWAUDIT-SECRET-REF:([0-9a-f]{16})$")


def fingerprint(key: bytes, secret_type: str, value: str) -> str:
    """Empreinte non réversible d'un secret.

    Args:
        key: Clé d'empreinte (dérivée de la clé maîtresse).
        secret_type: Nature du secret, incluse dans le calcul.
        value: Valeur du secret.

    Returns:
        16 chiffres hexadécimaux.
    """
    message = f"{secret_type}\x1f{value}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()[:FINGERPRINT_LENGTH]


def marker(reference: SecretRef) -> str:
    """Marqueur écrit par un renderer à la place d'un secret absent."""
    return MARKER_PREFIX + reference.fingerprint


def marker_fingerprint(value: str) -> str | None:
    """Empreinte portée par un marqueur, ou ``None`` si ``value`` n'en est pas un."""
    match = _MARKER_RE.match(value.strip())
    return match.group(1) if match else None


def make_secret_ref(key: bytes, secret_type: str, location: str, value: str) -> SecretRef:
    """Construit la référence d'un secret lu dans une configuration.

    Args:
        key: Clé d'empreinte.
        secret_type: Nature du secret.
        location: Emplacement dans la configuration d'origine.
        value: Valeur lue (éventuellement un marqueur produit par un renderer).

    Returns:
        La référence, sans valeur chiffrée.
    """
    known = marker_fingerprint(value)
    digest = known if known is not None else fingerprint(key, secret_type, value)
    return SecretRef(secret_type=secret_type, fingerprint=digest, location=location)
