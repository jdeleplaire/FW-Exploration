"""Mots de passe à usage unique basés sur le temps (TOTP, RFC 6238), implémentation interne.

Décision Q11 : pas de dépendance ``pyotp`` ; l'algorithme tient en quelques lignes de bibliothèque
standard et il est testé sur les vecteurs officiels de l'annexe B de la RFC 6238.

Paramètres retenus, compatibles avec les applications d'authentification courantes : HMAC-SHA1,
6 chiffres, pas de 30 secondes, tolérance d'un pas avant et après (dérive d'horloge).
"""

from __future__ import annotations

import base64
import hmac
import secrets
import struct
from urllib.parse import quote

DIGITS = 6
STEP_SECONDS = 30
WINDOW = 1  # nombre de pas tolérés de part et d'autre
SECRET_BYTES = 20  # 160 bits, taille recommandée par la RFC 4226 (§4)


def generate_secret() -> str:
    """Génère un secret TOTP aléatoire, encodé en base32 sans remplissage."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode().rstrip("=")


def _decode_secret(secret_b32: str) -> bytes:
    """Décode un secret base32 (avec ou sans remplissage, insensible à la casse)."""
    cleaned = secret_b32.replace(" ", "").upper()
    padding = "=" * (-len(cleaned) % 8)
    return base64.b32decode(cleaned + padding)


def hotp(key: bytes, counter: int, *, digits: int = DIGITS, digest: str = "sha1") -> str:
    """Calcule un code HOTP (RFC 4226) pour ``counter``.

    Args:
        key: Clé secrète brute.
        counter: Compteur (pour TOTP : numéro du pas de temps).
        digits: Nombre de chiffres du code.
        digest: Fonction de hachage (``sha1``, ``sha256`` ou ``sha512``).

    Returns:
        Le code, complété à gauche par des zéros.
    """
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def time_step(unix_time: float) -> int:
    """Retourne le numéro du pas de temps TOTP correspondant à ``unix_time``."""
    return int(unix_time // STEP_SECONDS)


def verify(
    secret_b32: str, code: str, unix_time: float, *, last_used_step: int | None
) -> int | None:
    """Vérifie un code TOTP, avec protection contre le rejeu.

    Args:
        secret_b32: Secret de l'utilisateur, en base32.
        code: Code saisi.
        unix_time: Instant de la vérification (secondes depuis l'époque Unix).
        last_used_step: Dernier pas déjà accepté pour cet utilisateur (rejeu interdit).

    Returns:
        Le pas de temps accepté (à mémoriser comme nouveau ``last_used_step``), ou ``None`` si le
        code est invalide ou rejoué.
    """
    normalized = code.strip().replace(" ", "")
    if len(normalized) != DIGITS or not normalized.isdigit():
        return None
    key = _decode_secret(secret_b32)
    current = time_step(unix_time)
    for step in range(current - WINDOW, current + WINDOW + 1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(hotp(key, step), normalized):
            return step
    return None


def provisioning_uri(secret_b32: str, *, account: str, issuer: str = "fwaudit") -> str:
    """Construit l'URI ``otpauth://`` à saisir dans une application d'authentification."""
    label = quote(f"{issuer}:{account}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )
