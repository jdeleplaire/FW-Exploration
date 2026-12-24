"""Découpage de ``show running-config`` en blocs et masquage des secrets (ADR-0018).

Un **bloc** est une commande de premier niveau et ses sous-commandes, indentées d'au moins une
espace. Les commentaires (``!``, ``:``) et l'habillage de la session (invite, pagination) sont
retirés. Les secrets sont remplacés par un marqueur avant toute autre analyse.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Final

from fwaudit.model.secrets import make_secret_ref, marker

VERSION_RE: Final = re.compile(r"^(ASA|NGFW) Version (\S+)")
HARDWARE_RE: Final = re.compile(r"^: Hardware:\s+([^,\s]+)")
_PROMPT_RE: Final = re.compile(r"^\S{0,80}[#>]\s?(?:(?:sh|show|more|changeto|terminal|exit)\b.*)?$")
_PAGER: Final = "<--- More --->"
_MASKED: Final = re.compile(r"^\*+$")
# Mot suivi d'un secret. ``key`` et ``password`` peuvent être suivis d'un type de chiffrement.
_SECRET_WORDS: Final = {
    "password": "password",  # nosec B105 - mot-clé de commande, pas une valeur
    "passwd": "password",  # nosec B105
    "key": "shared_secret",
    "pre-shared-key": "psk",
    "community": "snmp_community",
    "authentication-key": "shared_secret",
    "shared-secret": "shared_secret",
    "secret": "shared_secret",  # nosec B105
    "passphrase": "shared_secret",
    "md5": "shared_secret",
    "sha": "snmp_auth",
    "sha224": "snmp_auth",
    "sha256": "snmp_auth",
    "sha384": "snmp_auth",
    "password-encryption": "shared_secret",  # nosec B105
    "radius-common-pw": "password",  # nosec B105
    "key-string": "shared_secret",
}
# Mots qui ne portent un secret que dans une commande donnée (ailleurs : un algorithme).
_DIGESTS: Final = frozenset({"md5", "sha", "sha224", "sha256", "sha384"})
_DIGEST_COMMANDS: Final = ("snmp-server user", "ntp authentication-key", "ospf ")
_ENCRYPTION_TYPES: Final = frozenset({"0", "5", "6", "7", "8"})
# Texte libre : jamais interprété comme un secret.
_FREE_TEXT: Final = re.compile(
    r"^\s*(?:banner|description|access-list \S+ (?:line \d+ )?remark)\s", re.IGNORECASE
)
# Identifiants inclus dans une URL (``config-url ftp://compte:secret@serveur/…``).
_URL_PASSWORD: Final = re.compile(r"(://[^/\s:@]*:)([^@\s]+)(@)")
_SNMP_PRIVACY: Final = re.compile(r"^(?:des|3des|aes)$")


@dataclass
class Block:
    """Commande de premier niveau et ses sous-commandes.

    Attributes:
        rank: rang parmi les blocs du contexte (indépendant des commentaires et lignes vides).
        line: numéro de ligne dans le fichier.
        head: commande, secrets masqués.
        children: sous-commandes, indentation comprise.
        used: bloc pris en charge par un lecteur.
    """

    rank: int
    line: int
    head: str
    children: list[str] = field(default_factory=list)
    used: bool = False

    @property
    def words(self) -> list[str]:
        """Mots de la commande."""
        return self.head.split()

    @property
    def text(self) -> str:
        """Texte complet du bloc."""
        return "\n".join([self.head, *self.children])

    @property
    def last_line(self) -> int:
        """Dernière ligne du bloc (approchée si des commentaires s'y intercalent)."""
        return self.line + len(self.children)


@dataclass
class Segment:
    """Configuration d'un contexte.

    Attributes:
        blocks: commandes, dans l'ordre du fichier.
        version: ligne de version, si elle est présente.
        hardware: modèle annoncé dans les commentaires d'en-tête.
        masked: nombre de secrets remplacés.
    """

    blocks: list[Block] = field(default_factory=list)
    version: str | None = None
    hardware: str | None = None
    masked: int = 0


def read_segments(text: str, key: bytes) -> list[Segment]:
    """Découpe un fichier en contextes, puis en blocs.

    Chaque ligne « ASA Version » ouvre une nouvelle configuration : un fichier peut réunir celles
    de plusieurs contextes.
    """
    segments = [Segment()]
    for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        line = raw.replace(_PAGER, "").replace("\x08", "").replace("\r", "").rstrip()
        hardware = HARDWARE_RE.match(line)
        if VERSION_RE.match(line):
            if segments[-1].version is not None:
                segments.append(Segment())
            segments[-1].version = line
        elif hardware:
            segments[-1].hardware = hardware[1]
        elif line and line[0] not in ":!" and line.strip() != "!" and not _noise(line):
            _add(segments[-1], number, line, key)
    for segment in segments:
        segment.blocks = _split_object_nat(segment.blocks)
    return segments


def _noise(line: str) -> bool:
    """Invite de commande ou somme de contrôle, sans portée sur la configuration."""
    return line.startswith("Cryptochecksum:") or _PROMPT_RE.match(line) is not None


def _add(segment: Segment, number: int, line: str, key: bytes) -> None:
    """Ajoute une ligne au bloc courant, ou ouvre un bloc."""
    parent = segment.blocks[-1].head if line[0] == " " and segment.blocks else ""
    clean, count = mask(line, key, parent)
    segment.masked += count
    if parent:
        segment.blocks[-1].children.append(clean)
    else:
        segment.blocks.append(Block(0, number, clean.strip()))


def _split_object_nat(blocks: list[Block]) -> list[Block]:
    """Isole les commandes ``nat`` d'un ``object network`` dans leur propre bloc, et numérote."""
    result: list[Block] = []
    for block in blocks:
        nat = [c for c in block.children if c.split()[0] == "nat"]
        if block.head.startswith("object network ") and nat:
            others = [c for c in block.children if c not in nat]
            if others:
                result.append(Block(0, block.line, block.head, others))
            result.extend(Block(0, block.line, block.head, [item]) for item in nat)
        else:
            result.append(block)
    for rank, block in enumerate(result, start=1):
        block.rank = rank
    return result


def mask(line: str, key: bytes, parent: str = "") -> tuple[str, int]:
    """Remplace les secrets d'une ligne par des marqueurs.

    Args:
        line: commande ou sous-commande.
        key: clé d'empreinte.
        parent: commande parente, reprise dans l'emplacement du secret.

    Returns:
        La ligne masquée et le nombre de valeurs remplacées.
    """
    if _FREE_TEXT.match(line):
        return line, 0
    parts = re.split(r"(\s+)", line)  # mots aux rangs pairs, blancs aux rangs impairs
    words = parts[::2]
    count = 0
    for position, kind in _secret_positions(words, parent):
        value = words[position]
        location = " ".join([*parent.split()[:3], *words[: position - 1]]).strip()
        text = marker(make_secret_ref(key, kind, location, value))
        count += text != value
        parts[position * 2] = text
    result = "".join(parts)
    for match in reversed(list(_URL_PASSWORD.finditer(result))):
        text = marker(make_secret_ref(key, "password", words[0] or "url", match[2]))
        count += text != match[2]
        result = result[: match.start(2)] + text + result[match.end(2) :]
    return result, count


def _kind(word: str) -> str | None:
    """Nature du secret annoncé par ``word``, s'il en annonce un."""
    return "password" if word.endswith("-password") else _SECRET_WORDS.get(word)


def _secret_positions(words: list[str], parent: str) -> list[tuple[int, str]]:
    """Rang et nature de chaque mot secret (les valeurs déjà masquées ``*****`` sont laissées)."""
    lowered = [word.lower() for word in words]
    command = " ".join(word for word in lowered if word)
    has_digest = any(prefix in f"{command} " for prefix in _DIGEST_COMMANDS)
    found: list[tuple[int, str]] = []
    for index, word in enumerate(lowered[:-1]):
        kind = _kind(word)
        if word in _DIGESTS and not has_digest:
            continue
        if kind is None:
            if _SNMP_PRIVACY.match(word) and command.startswith("snmp-server user"):
                offset = 2 if word == "aes" and words[index + 1].isdigit() else 1
                found.append((index + offset, "snmp_priv"))
            continue
        position = index + 1
        if lowered[position] in _ENCRYPTION_TYPES and position + 1 < len(words):
            position += 1
        elif lowered[position] == "eigrp":  # authentication key eigrp <as> <clé> key-id <n>
            position += 2
        if not _is_reference(f"{parent} {command}".strip(), word, lowered[index + 1]):
            found.append((position, kind))
    return [(p, k) for p, k in found if p < len(words) and words[p] and not _MASKED.match(words[p])]


def _is_reference(command: str, word: str, following: str) -> bool:
    """Vrai si le mot suivant désigne un réglage et non une valeur secrète.

    ``ntp server A key 1`` cite un numéro de clé ; ``password encryption aes`` ou
    ``key chain NOM`` ne portent aucun secret.
    """
    if word == "key":
        return following in {"chain", "config-key"} or command.startswith(
            ("ntp server", "crypto key", "key chain")
        )
    if word == "authentication-key":  # ntp authentication-key <n> md5 <clé>
        return command.startswith("ntp ")
    return word == "password" and command.startswith("password encryption aes")
