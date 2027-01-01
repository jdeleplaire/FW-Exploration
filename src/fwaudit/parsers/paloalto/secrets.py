"""Masquage des secrets d'une configuration PAN-OS avant toute analyse.

Le masquage porte sur **tout l'arbre**, y compris les parties que le parseur ne comprend pas et
qui seront conservées telles quelles (IKE, profils de serveurs, certificats…) : aucun secret ne
peut ainsi atteindre le NIR, la base ou un export. Chaque valeur est remplacée par le marqueur
de son empreinte, que le parseur et le renderer savent relire.
"""

from __future__ import annotations

import re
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
    "auth-key": "key",
    "authentication-key": "key",
    "client-secret": "secret",
    "secret-access-key": "key",
    "access-key": "key",
    "vm-auth-key": "key",
    "master-key": "key",
    "passwd": "password",  # nosec B105
    "psk": "psk",
}
#: Formes de secret reconnues quelle que soit la balise : valeur chiffrée par PAN-OS, hash de mot
#: de passe Unix, clé privée PEM.
_SECRET_VALUE: Final = re.compile(
    r"^-AQ==|^\$(?:1|2[aby]?|5|6|y)\$|-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"
)
#: Mot de passe porté par une URL (``https://compte:secret@hote``).
_URL_PASSWORD: Final = re.compile(r"(?P<head>\w+://[^/\s:@]*:)(?P<secret>[^/\s@]+)(?=@)")


def location(element: Element) -> str:
    """Emplacement lisible d'un secret (balises et noms, sans valeur)."""
    return "/".join(f"{tag}[{name}]" if name else tag for tag, name in path_steps(element))


def _mask_url(element: Element, key: bytes) -> int:
    """Masque le mot de passe des URL citées dans le texte de ``element``."""
    text = element.text or ""
    if "://" not in text:
        return 0
    found = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal found
        value = match["secret"]
        found += secrets.marker_fingerprint(value) is None
        reference = secrets.make_secret_ref(key, "password", location(element), value)
        return match["head"] + secrets.marker(reference)

    element.text = _URL_PASSWORD.sub(replace, text)
    return found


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
        value = (element.text or "").strip()
        if not value:
            continue
        secret_type = SECRET_TAGS.get(str(element.tag))
        if secret_type is None and _SECRET_VALUE.search(value):
            secret_type = "encrypted"  # noqa: S105 - catégorie  # nosec B105
        if secret_type is None:
            count += _mask_url(element, key)
            continue
        if len(element):
            continue
        if secrets.marker_fingerprint(value) is None:
            count += 1
        reference = secrets.make_secret_ref(key, secret_type, location(element), value)
        element.text = secrets.marker(reference)
    return count
