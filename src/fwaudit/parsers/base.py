"""Contrat commun des parseurs : détection par le contenu et production du NIR (ADR-0004, ADR-0008).

Un parseur reçoit des octets hostiles et rend un :class:`ParseResult` : un document NIR validé et
un rapport des points relevés (blocs non analysés, sémantique partiellement modélisée…). Il ne
touche ni à la base de données ni au réseau : il s'exécute dans un sous-processus isolé.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.report import ConversionReport


@dataclass(frozen=True)
class ParseRequest:
    """Entrée d'un parseur.

    Attributes:
        data: contenu brut du fichier importé.
        filename: nom du fichier, sans chemin (pour ``SourceRef``).
        imported_at: date d'import, avec fuseau.
        fingerprint_key: clé d'empreinte des secrets (dérivée de la clé maîtresse).
    """

    data: bytes
    filename: str
    imported_at: datetime
    fingerprint_key: bytes


@dataclass(frozen=True)
class ParseResult:
    """Sortie d'un parseur.

    Attributes:
        document: document NIR validé.
        report: points relevés pendant l'analyse.
    """

    document: NirDocument
    report: ConversionReport


class Parser(Protocol):
    """Parseur d'un format de configuration."""

    name: str
    version: str
    vendor: Vendor
    label: str

    def detect(self, data: bytes) -> bool:
        """Indique, d'après les premiers octets, si ``data`` est dans le format du parseur."""
        ...  # pragma: no cover - protocole

    def parse(self, request: ParseRequest) -> ParseResult:
        """Analyse le fichier et produit le NIR.

        Raises:
            ValidationError: fichier invalide ou hostile.
        """
        ...  # pragma: no cover - protocole
