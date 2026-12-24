"""Masquage des secrets d'une instruction Junos, avant toute analyse (ADR-0019).

Deux critères se complètent : la forme de la valeur (``$9$``, ``$6$``…, quel que soit le mot qui
la précède) et le mot-clé qui l'annonce. Une valeur masquée devient un marqueur portant son
empreinte : deux secrets identiques restent reconnaissables sans être lisibles.
"""

from __future__ import annotations

import re
from typing import Final

from fwaudit.model.secrets import make_secret_ref, marker, marker_fingerprint

_CIPHERED: Final = re.compile(r"^\$(?:1|5|6|8|9|sha1|sha256)\$")
_KEYWORD: Final = re.compile(
    r"(?:^|-)(?:password|passwd|secret|passphrase|psk|bindpw|cak|ascii-text|hexadecimal"
    r"|authentication-key|privacy-key|key-string|shared-key)$|^auth_key$|^wep-key-\d$"
)
#: ``password`` suivi d'une règle de complexité, ou d'un mot de la grammaire, n'annonce rien.
_NOT_A_SECRET: Final = re.compile(
    r"^(?:(?:minimum|maximum)-.*|change-type|format|ascii-text|hexadecimal|key|local|remote"
    r"|(?:pap|chap)-.*)$"
)
_PRIVATE_KEY: Final = re.compile(r"PRIVATE KEY")
_URL_PASSWORD: Final = re.compile(r"(://[^/\s:@]*:)([^@\s]+)(@)")
_TYPES: Final = {
    "encrypted-password": "password",  # nosec B105 - mots-clés de commande, pas des valeurs
    "password": "password",  # nosec B105
    "ascii-text": "psk",
    "hexadecimal": "psk",
    "community": "snmp_community",
}


class Masker:
    """Remplace les secrets par des marqueurs.

    Attributes:
        count: nombre de secrets remplacés.
    """

    def __init__(self, key: bytes) -> None:
        """Prépare le masquage.

        Args:
            key: clé d'empreinte.
        """
        self.key = key
        self.count = 0

    def mask(self, words: list[str]) -> list[str]:
        """Instruction dont les secrets sont remplacés."""
        found: list[str] = []
        for position, word in enumerate(words):
            announced = self._announced(words, position)
            if announced or _CIPHERED.match(word) or _PRIVATE_KEY.search(word):
                found.append(self._marker(word, _TYPES.get(announced or "", "shared_secret")))
            else:
                found.append(_URL_PASSWORD.sub(self._url, word))
        return found

    def hide(self, word: str) -> str:
        """Marqueur d'une valeur signalée comme secrète par l'équipement."""
        return self._marker(word, "shared_secret")

    def _marker(self, value: str, kind: str) -> str:
        self.count += marker_fingerprint(value) is None
        return marker(make_secret_ref(self.key, kind, "junos", value))

    def _url(self, match: re.Match[str]) -> str:
        return match[1] + self._marker(match[2], "password") + match[3]

    @staticmethod
    def _announced(words: list[str], position: int) -> str | None:
        """Mot-clé qui annonce que le mot à ``position`` est un secret."""
        previous = words[position - 1] if position else ""
        if previous == "community" and "snmp" in words[: position - 1]:
            return previous
        if previous == "community-name" and "snmp" in words[: position - 1]:
            return "community"
        if _KEYWORD.search(previous) and not _NOT_A_SECRET.match(words[position]):
            return previous
        return None
