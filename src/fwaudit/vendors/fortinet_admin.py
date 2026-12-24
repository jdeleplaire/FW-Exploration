"""Administration FortiOS : valeurs par défaut et empreinte des faits (ADR-0016).

Partagé par le parseur et le renderer FortiOS, qui ne se rencontrent que par le NIR : le
parseur calcule l'empreinte des faits lus, le renderer la recalcule pour savoir s'il peut
réécrire les sections d'administration d'origine telles quelles.
"""

from __future__ import annotations

import hashlib
import json
from typing import Final

from pydantic import JsonValue

from fwaudit.model.policy import AdminAccess

#: Délai d'inactivité par défaut d'une session d'administration FortiOS, en minutes (« à
#: vérifier », ADR-0016), appliqué quand ``system global`` ne le précise pas.
DEFAULT_ADMIN_TIMEOUT: Final = 5
#: Texte retenu pour la bannière quand elle est activée sans message personnalisé.
DEFAULT_BANNER: Final = "(message pre_admin-disclaimer-text par défaut de FortiOS)"
#: Libellé du service NTP FortiGuard (``system ntp`` de type ``fortiguard``).
FORTIGUARD_NTP: Final = "fortiguard"
BANNER_SECTION: Final = "system replacemsg admin pre_admin-disclaimer-text"
SYSLOG_SECTIONS: Final = tuple(
    f"log {name} setting" for name in ("syslogd", "syslogd2", "syslogd3", "syslogd4")
)


def digest(facts: dict[str, JsonValue]) -> str:
    """Empreinte des faits d'administration (détecte une modification avant rendu)."""
    text = json.dumps(facts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def facts_of(access: AdminAccess, hostname: str | None) -> dict[str, JsonValue]:
    """Faits d'un accès d'administration, sous la forme couverte par :func:`digest`."""
    return {
        "hostname": hostname,
        "banner": access.banner,
        "timeout": access.session_timeout_minutes,
        "aaa": list(access.aaa_servers),
        "ntp": list(access.ntp_servers),
        "syslog": list(access.syslog_servers),
        "snmp": list(access.snmp_versions),
        "communities": [ref.fingerprint for ref in access.snmp_communities],
        "accounts": [
            [a.name, a.role, a.password.fingerprint if a.password else None]
            for a in access.local_accounts
        ],
    }
