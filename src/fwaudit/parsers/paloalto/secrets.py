"""Masquage des secrets d'une configuration PAN-OS avant toute analyse (ADR-0004 §6, ADR-0008 §3).

Le masquage porte sur **tout l'arbre**, y compris les parties que le parseur ne comprend pas et
qui seront conservées telles quelles (IKE, profils de serveurs, certificats…) : aucun secret ne
peut ainsi atteindre le NIR, la base ou un export. Chaque valeur est remplacée par le marqueur
de son empreinte, que le parseur et le renderer savent relire.
"""

from __future__ import annotations

from typing import Final

from fwaudit.core.xml import Element
from fwaudit.model import secrets
from fwaudit.parsers.paloalto.walker import path_steps

#: Balises PAN-OS dont le texte est un secret (liste volontairement large) et nature du secret.
#: Les valeurs sont des **noms de catégories**, pas des secrets (faux positifs bandit B105).
SECRET_TAGS: Final[dict[str, str]] = {
    "phash": "password_hash",
    "password": "password",  # nosec B105
    "key": "key",
    "secret": "secret",  # nosec B105
    "shared-secret": "secret",
    "pre-shared-key": "psk",
    "snmp-community-string": "snmp_community",
    "community": "snmp_community",
    "authpwd": "snmp_auth_password",
    "privpwd": "snmp_priv_password",
    "auth-password": "password",
    "priv-password": "password",
    "bind-password": "password",
    "passphrase": "passphrase",  # nosec B105
    "private-key": "private_key",
    "api-key": "api_key",
    "otp-secret": "secret",
}


def location(element: Element) -> str:
    """Emplacement lisible d'un secret (balises et noms, sans valeur)."""
    return "/".join(f"{tag}[{name}]" if name else tag for tag, name in path_steps(element))


def mask_secrets(root: Element, key: bytes) -> int:
    """Remplace en place chaque secret par son marqueur d'empreinte.

    Args:
        root: Racine du document.
        key: Clé d'empreinte.

    Returns:
        Le nombre de secrets masqués (hors marqueurs déjà présents).
    """
    count = 0
    for element in root.iter():
        secret_type = SECRET_TAGS.get(str(element.tag))
        value = (element.text or "").strip()
        if secret_type is None or len(element) or not value:
            continue
        if secrets.marker_fingerprint(value) is None:
            count += 1
        reference = secrets.make_secret_ref(key, secret_type, location(element), value)
        element.text = secrets.marker(reference)
    return count
