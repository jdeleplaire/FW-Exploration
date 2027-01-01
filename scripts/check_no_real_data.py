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
    * Seule exemption : les guides publics de l'ANSSI listés ci-dessous, si leur empreinte SHA-256
      est exactement celle attendue (leurs octets compressés imitent des adresses IPv6).

Usage : ``python scripts/check_no_real_data.py <fichiers...>``
(appelé automatiquement par pre-commit).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sys
from pathlib import Path

# Répertoire où les jeux de test synthétiques sont autorisés.
SYNTHETIC_DIR = Path("tests/fixtures/synthetic")

# Fichiers d'outillage exemptés de l'analyse par mots-clés
# (ils contiennent ces mots-clés eux-mêmes).
KEYWORD_EXEMPT = {Path("scripts/check_no_real_data.py")}

# Guides publics de l'ANSSI (Licence Ouverte) : exemptés à l'identique. Accord du 2027-01-01.
PUBLIC_DOCUMENTS = {
    Path("docs/referentiels/anssi-dat-nt-006-v1.0.pdf"): (
        "cae63c9ee41431afd3e904d58b3072593d721abca39c8f75b74f130143ce9964"
    ),
    Path("docs/referentiels/anssi-dat-nt-32-v1.0.pdf"): (
        "dae533f93592f05123b1942bc7937716e7e961a00feb69b7181c8371d42435dc"
    ),
    Path("docs/referentiels/anssi-pa-012-v2.0.pdf"): (
        "0678e0622c43dad22202d69b11bb3a50e746473ca061c4048a5243d2f6527dd4"
    ),
    Path("docs/referentiels/anssi-pa-022-v3.0.pdf"): (
        "f7c943ec8788c797d4db829ddfca0919c543d3b046cec120e7433de2a3a25510"
    ),
    Path("docs/referentiels/anssi-pa-044-v1.0.pdf"): (
        "bbbcd63e2189cf0d205c9c87ebfa2ad508eda7dbc79546e420067a5c7b8e40cf"
    ),
    Path("docs/referentiels/anssi-pa-066-v3.0.pdf"): (
        "44021a8e36e5c15e7121a858bb0c0e7543bdfaa6cb49d410c30325e3ca99781f"
    ),
}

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


def _is_public_document(path: Path, data: bytes) -> bool:
    """Indique si le fichier est un document public attendu, non modifié."""
    return PUBLIC_DOCUMENTS.get(path) == hashlib.sha256(data).hexdigest()


def check_file(path: Path) -> list[str]:
    """Analyse un fichier et retourne la liste des problèmes détectés."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if _is_public_document(path, data):
        return []
    content = data.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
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
