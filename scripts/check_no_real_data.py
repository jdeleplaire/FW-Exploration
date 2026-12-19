"""Hook pre-commit : empêche de commiter des données réelles (configurations, logs, adresses IP).

Pourquoi : le projet manipule des configurations de firewalls de production. Une fuite sur GitHub
serait un incident de sécurité. Ce script complète le .gitignore et gitleaks.

Règles :
    * Hors de ``tests/fixtures/synthetic/``, refuse les fichiers dont le contenu ressemble à une
      configuration firewall (mots-clés caractéristiques des 5 constructeurs).
    * Partout, refuse les adresses IPv4 qui ne sont ni de documentation (RFC 5737), ni de bouclage,
      ni des exemples génériques autorisés ci-dessous.
    * Partout, refuse les adresses IPv6 hors de la plage de documentation (RFC 3849, 2001:db8::/32)
      et du bouclage.

Usage : ``python scripts/check_no_real_data.py <fichiers...>``
(appelé automatiquement par pre-commit).
"""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

# Répertoire où les jeux de test synthétiques sont autorisés.
SYNTHETIC_DIR = Path("tests/fixtures/synthetic")

# Fichiers d'outillage exemptés de l'analyse par mots-clés
# (ils contiennent ces mots-clés eux-mêmes).
KEYWORD_EXEMPT = {Path("scripts/check_no_real_data.py")}

# Signatures typiques de configurations constructeur (liste volontairement prudente).
CONFIG_SIGNATURES = [
    re.compile(r"^config firewall policy", re.MULTILINE),  # Fortinet
    re.compile(r"<config version=\"[\d.]+\"", re.MULTILINE),  # Palo Alto
    re.compile(r"^ASA Version \d", re.MULTILINE),  # Cisco ASA
    re.compile(r"^set security policies from-zone", re.MULTILINE),  # Juniper
    re.compile(r"^:\s*\(.*\n\s*:AdminInfo", re.MULTILINE),  # Check Point (objects_5_0.C)
]

# Plages IPv4 autorisées dans le code et la documentation.
ALLOWED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",  # RFC 5737 TEST-NET-1
        "198.51.100.0/24",  # RFC 5737 TEST-NET-2
        "203.0.113.0/24",  # RFC 5737 TEST-NET-3
        "127.0.0.0/8",  # bouclage
        "0.0.0.0/32",  # « any »
        "255.255.255.255/32",
    )
]
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Plages IPv6 autorisées : documentation (RFC 3849), bouclage, adresse non spécifiée.
ALLOWED_NETWORKS_V6 = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "::1/128", "::/128")]
# Candidats IPv6 : suites de chiffres hexadécimaux et de « : ». Le filtrage fin est fait par
# ``ipaddress`` ; on exige au moins deux groupes non vides pour ignorer les tranches Python
# (``x[::2]``) et les horaires (``12:30:45``, invalides en IPv6).
IPV6_CANDIDATE_RE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![\w:])")
MIN_IPV6_GROUPS = 2


def _is_allowed_ip(text: str) -> bool:
    """Indique si une chaîne IPv4 trouvée est autorisée (documentation, bouclage, masque)."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True  # pas une IP valide (ex. numéro de version) : on ignore
    # Les masques de sous-réseau (255.x.x.x) sont tolérés car omniprésents et non identifiants.
    if text.startswith("255."):
        return True
    return any(ip in net for net in ALLOWED_NETWORKS)


def _forbidden_ipv6(content: str) -> list[str]:
    """Retourne les adresses IPv6 trouvées dans ``content`` qui ne sont pas autorisées."""
    found: list[str] = []
    for token in IPV6_CANDIDATE_RE.findall(content):
        if sum(1 for group in token.split(":") if group) < MIN_IPV6_GROUPS:
            continue
        try:
            ip = ipaddress.IPv6Address(token)
        except ValueError:
            continue  # horaires, adresses MAC, etc. : pas une IPv6
        if not any(ip in net for net in ALLOWED_NETWORKS_V6):
            found.append(token)
    return found


def check_file(path: Path) -> list[str]:
    """Analyse un fichier et retourne la liste des problèmes détectés."""
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    problems: list[str] = []
    in_synthetic = SYNTHETIC_DIR in path.parents
    if not in_synthetic and path not in KEYWORD_EXEMPT:
        for sig in CONFIG_SIGNATURES:
            if sig.search(content):
                problems.append(f"{path}: ressemble à une configuration firewall réelle")
                break
    for match in IPV4_RE.findall(content):
        if not _is_allowed_ip(match):
            problems.append(f"{path}: adresse IP non autorisée {match} (utiliser RFC 5737)")
    for match in _forbidden_ipv6(content):
        problems.append(f"{path}: adresse IPv6 non autorisée {match} (utiliser 2001:db8::/32)")
    return problems


def main(argv: list[str]) -> int:
    """Point d'entrée : retourne 1 si au moins un fichier est refusé."""
    problems = [p for name in argv for p in check_file(Path(name))]
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
