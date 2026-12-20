"""Masquage des secrets d'une configuration FortiOS avant toute autre analyse (ADR-0004 §6).

Chaque secret (mot de passe chiffré ``ENC …``, clé pré-partagée, secret RADIUS, clé privée,
communauté SNMP…) est remplacé dans l'arbre par un marqueur portant son empreinte non
réversible : aucune valeur ne peut ensuite atteindre le NIR, un bloc conservé ou un rapport.
"""

from __future__ import annotations

from typing import Final

from fwaudit.model.objects import SecretRef
from fwaudit.model.secrets import make_secret_ref, marker
from fwaudit.vendors.fortinet import ENCRYPTED_PREFIX, SECRET_SETTINGS
from fwaudit.vendors.fortinet_cli import Node, Setting, Token, path_names, walk

PRIVATE_KEY_MARK: Final = "PRIVATE KEY-----"
#: Blocs dont le réglage ``name`` est la communauté SNMP elle-même.
COMMUNITY_PATH: Final = "system snmp community"


def location(node: Node, key: str) -> str:
    """Emplacement lisible d'un réglage : blocs ancêtres, entrée, puis nom du réglage."""
    names = [*path_names(node), node.name] if node.kind != "root" else []
    return "/".join([*names, key])


def is_secret(node: Node, setting: Setting) -> bool:
    """Vrai si le réglage porte un secret."""
    texts = setting.texts
    if not texts:
        return False
    if setting.key in SECRET_SETTINGS or texts[0] == ENCRYPTED_PREFIX:
        return True
    if any(PRIVATE_KEY_MARK in text for text in texts):
        return True
    parent = node.parent
    return setting.key == "name" and parent is not None and parent.name == COMMUNITY_PATH


def secret_ref(key: bytes, node: Node, setting: Setting) -> SecretRef:
    """Référence du secret porté par ``setting`` (valeur d'origine ou marqueur déjà posé)."""
    return make_secret_ref(key, setting.key, location(node, setting.key), " ".join(setting.texts))


def mask_secrets(root: Node, key: bytes) -> int:
    """Remplace chaque secret par son marqueur.

    Args:
        root: racine de l'arbre.
        key: clé d'empreinte.

    Returns:
        Nombre de secrets masqués (les marqueurs déjà présents ne sont pas comptés).
    """
    count = 0
    for node in walk(root):
        for setting in node.settings.values():
            if not is_secret(node, setting):
                continue
            text = marker(secret_ref(key, node, setting))
            if setting.texts != [text]:
                count += 1
            setting.values = [Token(text)]
    return count
