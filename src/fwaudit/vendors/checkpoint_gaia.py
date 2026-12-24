"""Commandes Gaia partagées par le parseur et le renderer (ADR-0017).

``show configuration`` produit une suite de commandes clish (``set …``, ``add …``). Le parseur
conserve les lignes comprises et l'empreinte des faits lus ; le renderer réécrit ces lignes à
l'identique tant que l'empreinte n'a pas changé, sinon il les régénère depuis le NIR.
"""

from __future__ import annotations

import re
from typing import Final

from pydantic import JsonValue

from fwaudit.model.policy import AdminAccess, Context, Device
from fwaudit.vendors.checkpoint import digest_of

TELNET: Final = "telnet"
SNMP_ALL: Final = ("v1", "v2c", "v3")
SNMP_V3: Final = ("v3",)
# Mots-clés suivis d'un secret, dans n'importe quelle commande.
_SECRET_WORD: Final = re.compile(
    r"^(?:.*password-hash|password|.*secret|.*pass-phrase(?:-hashed)?|community|authkey|key)$"
)
_WORD: Final = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_ESCAPE: Final = re.compile(r"\\(.)")


def split_words(line: str) -> list[str]:
    """Mots d'une commande, sans guillemets."""
    words = []
    for match in _WORD.finditer(line):
        quoted = match[1]
        words.append(_ESCAPE.sub(r"\1", quoted) if quoted is not None else match[2])
    return words


def secret_positions(words: list[str]) -> list[int]:
    """Rangs des mots qui portent un secret."""
    return [i + 1 for i, word in enumerate(words[:-1]) if _SECRET_WORD.match(word)]


def facts_of(device: Device, context: Context) -> dict[str, JsonValue]:
    """Faits modélisés d'une configuration Gaia, sous une forme indépendante du texte."""
    names = {interface.id: interface.name for interface in context.interfaces}
    return {
        "hostname": device.name,
        "interfaces": [
            [i.name, list(i.addresses), i.enabled, i.comment] for i in context.interfaces
        ],
        "routes": [
            [r.destination, r.gateway, names.get(r.interface_id or ""), r.metric]
            for r in context.routes
        ],
        "admin": _admin_facts(context.admin_access, names),
    }


def facts_digest(device: Device, context: Context) -> str:
    """Empreinte des faits : révèle une modification faite depuis l'import."""
    return digest_of(facts_of(device, context))


def _admin_facts(admin: AdminAccess | None, names: dict[str, str]) -> JsonValue:
    if admin is None:
        return None
    return {
        "services": [[names.get(s.interface_id), list(s.protocols)] for s in admin.services],
        "banner": admin.banner,
        "timeout": admin.session_timeout_minutes,
        "ntp": list(admin.ntp_servers),
        "syslog": list(admin.syslog_servers),
        "aaa": list(admin.aaa_servers),
        "snmp": list(admin.snmp_versions),
        "communities": [ref.fingerprint for ref in admin.snmp_communities],
        "accounts": [
            [a.name, a.role, a.password.fingerprint if a.password else None]
            for a in admin.local_accounts
        ],
    }
