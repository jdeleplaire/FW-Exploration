"""Contrat commun des parseurs : détection par le contenu et production du NIR.

Un parseur reçoit des octets hostiles et rend un :class:`ParseResult` : un document NIR validé et
un rapport des points relevés (blocs non analysés, sémantique partiellement modélisée…). Il ne
touche ni à la base de données ni au réseau : il s'exécute dans le worker, un conteneur séparé
sans réseau.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from fwaudit.core.xml import MAX_ELEMENTS
from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.report import ConversionReport
from fwaudit.parsers.archive import ArchiveLimits


@dataclass(frozen=True)
class ParseRequest:
    """Entrée d'un parseur.

    Attributes:
        data: contenu brut du fichier importé.
        filename: nom du fichier, sans chemin (pour ``SourceRef``).
        imported_at: date d'import, avec fuseau.
        fingerprint_key: clé d'empreinte des secrets (dérivée de la clé maîtresse).
        max_elements: nombre maximal d'éléments XML acceptés.
        archive_limits: bornes de lecture d'une archive.
    """

    data: bytes
    filename: str
    imported_at: datetime
    fingerprint_key: bytes
    max_elements: int = MAX_ELEMENTS
    archive_limits: ArchiveLimits = field(default_factory=ArchiveLimits)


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
