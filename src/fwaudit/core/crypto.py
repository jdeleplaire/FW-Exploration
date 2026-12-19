"""Chiffrement des secrets au repos (AES-256-GCM) avec une clé maîtresse.

Usage en phase 1 : chiffrement des secrets TOTP des utilisateurs. Réutilisé plus tard pour les
fichiers d'origine conservés (ADR-0008).

Pourquoi AES-GCM avec données associées (AAD) : l'AAD lie le chiffré à son contexte (ex.
``"totp:<user_id>"``) ; un chiffré recopié sur une autre ligne de la base devient indéchiffrable.
"""

from __future__ import annotations

import base64
import binascii
import os
import secrets
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fwaudit.core.errors import ConfigurationError, IntegrityError

KEY_BYTES = 32
NONCE_BYTES = 12
_VERSION = b"\x01"  # préfixe de format, pour permettre une évolution future


class SecretBox:
    """Chiffre et déchiffre de petits secrets avec une clé maîtresse AES-256.

    Args:
        key: Clé de 32 octets.

    Example:
        >>> box = SecretBox(bytes(32))
        >>> box.decrypt(box.encrypt(b"s", context="x"), context="x")
        b's'
    """

    def __init__(self, key: bytes) -> None:
        """Initialise la boîte avec ``key`` (32 octets)."""
        if len(key) != KEY_BYTES:
            msg = "la clé maîtresse doit faire 32 octets"
            raise ConfigurationError(msg)
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: bytes, *, context: str) -> bytes:
        """Chiffre ``plaintext`` ; ``context`` est authentifié mais non chiffré."""
        nonce = os.urandom(NONCE_BYTES)
        return _VERSION + nonce + self._aead.encrypt(nonce, plaintext, context.encode())

    def decrypt(self, blob: bytes, *, context: str) -> bytes:
        """Déchiffre ``blob`` produit par :meth:`encrypt` avec le même ``context``.

        Raises:
            IntegrityError: si le chiffré est altéré, mal formé ou lié à un autre contexte.
        """
        if len(blob) < 1 + NONCE_BYTES or blob[:1] != _VERSION:
            msg = "secret chiffré mal formé"
            raise IntegrityError(msg)
        nonce, ciphertext = blob[1 : 1 + NONCE_BYTES], blob[1 + NONCE_BYTES :]
        try:
            return self._aead.decrypt(nonce, ciphertext, context.encode())
        except InvalidTag as exc:
            msg = "secret chiffré altéré ou contexte invalide"
            raise IntegrityError(msg) from exc


def generate_master_key() -> str:
    """Génère une clé maîtresse aléatoire, encodée en base64 (format du fichier de clé)."""
    return base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()


def load_master_key(path: Path) -> bytes:
    """Charge la clé maîtresse depuis ``path``.

    Le fichier ne doit être lisible que par son propriétaire : une clé lisible par d'autres comptes
    est refusée plutôt que silencieusement acceptée.

    Raises:
        ConfigurationError: fichier absent, droits trop ouverts ou contenu invalide.
    """
    try:
        mode = path.stat().st_mode
        raw = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"clé maîtresse illisible : {path}"
        raise ConfigurationError(msg) from exc
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        msg = f"droits trop ouverts sur la clé maîtresse (attendu 0400 ou 0600) : {path}"
        raise ConfigurationError(msg)
    try:
        key = base64.b64decode(raw, validate=True)
    except binascii.Error as exc:
        msg = "clé maîtresse : base64 invalide"
        raise ConfigurationError(msg) from exc
    if len(key) != KEY_BYTES:
        msg = "clé maîtresse : longueur invalide (32 octets attendus)"
        raise ConfigurationError(msg)
    return key
