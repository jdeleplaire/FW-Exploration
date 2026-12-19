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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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


def derive_key(master_key: bytes, purpose: str) -> bytes:
    """Dérive une sous-clé de 32 octets dédiée à un usage (HKDF-SHA256).

    Pourquoi : un composant moins sûr (ex. le sous-processus de parsing, ADR-0008) reçoit une clé
    qui ne sert qu'à son usage, jamais la clé maîtresse elle-même.

    Args:
        master_key: Clé maîtresse.
        purpose: Libellé d'usage, par exemple ``"secret-fingerprint"``.

    Returns:
        La sous-clé.
    """
    hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=purpose.encode())
    return hkdf.derive(master_key)


def seal_blob(box: SecretBox, data: bytes, *, context: str) -> bytes:
    """Chiffre un fichier volumineux par enveloppe (clé par fichier enveloppée, ADR-0008 §3).

    La clé de fichier est aléatoire ; seule son enveloppe dépend de la clé maîtresse, ce qui
    permet une rotation sans rechiffrer les données.

    Args:
        box: Boîte de la clé maîtresse.
        data: Contenu à chiffrer.
        context: Contexte authentifié (ex. ``"import:42"``).

    Returns:
        ``longueur de l'enveloppe (2 octets) || enveloppe || chiffré``.
    """
    file_key = secrets.token_bytes(KEY_BYTES)
    wrapped = box.encrypt(file_key, context=f"{context}:key")
    sealed = SecretBox(file_key).encrypt(data, context=context)
    return len(wrapped).to_bytes(2, "big") + wrapped + sealed


def open_blob(box: SecretBox, blob: bytes, *, context: str) -> bytes:
    """Déchiffre un contenu produit par :func:`seal_blob`.

    Raises:
        IntegrityError: contenu altéré, tronqué ou lié à un autre contexte.
    """
    size = int.from_bytes(blob[:2], "big")
    if len(blob) < 2 + size:
        msg = "contenu chiffré tronqué"
        raise IntegrityError(msg)
    file_key = box.decrypt(blob[2 : 2 + size], context=f"{context}:key")
    return SecretBox(file_key).decrypt(blob[2 + size :], context=context)
