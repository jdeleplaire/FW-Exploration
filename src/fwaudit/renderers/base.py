"""Contrat commun des renderers : NIR vers configuration native (ADR-0004).

Un renderer **n'envoie jamais** rien à un équipement : il produit un texte exporté, accompagné
d'un rapport des pertes et des points à reprendre (secrets absents, éléments non traduisibles).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fwaudit.model.base import Vendor
from fwaudit.model.document import NirDocument
from fwaudit.model.report import ConversionReport


@dataclass(frozen=True)
class RenderResult:
    """Sortie d'un renderer.

    Attributes:
        text: configuration native produite.
        filename: nom de fichier suggéré pour l'export.
        media_type: type MIME du texte.
        report: pertes et points à reprendre.
    """

    text: str
    filename: str
    media_type: str
    report: ConversionReport


class Renderer(Protocol):
    """Renderer vers un format de configuration."""

    name: str
    vendor: Vendor

    def render(self, document: NirDocument) -> RenderResult:
        """Produit la configuration native du document."""
        ...  # pragma: no cover - protocole
