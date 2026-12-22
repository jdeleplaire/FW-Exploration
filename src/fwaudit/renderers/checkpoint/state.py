"""État du rendu Check Point : objets émis, identifiants et rapport (ADR-0017)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import JsonValue

from fwaudit.model.base import NirElement
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.vendors.checkpoint import EXT_SETTINGS, EXT_UID, Json, derived_uid


@dataclass
class RenderState:
    """Points relevés et objets produits, communs à tout le document."""

    issues: list[ConversionIssue] = field(default_factory=list)
    objects: dict[str, Json] = field(default_factory=dict)

    def issue(
        self,
        severity: Severity,
        feature: str,
        explanation: str,
        element_id: str | None = None,
    ) -> None:
        """Ajoute un point au rapport."""
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )

    def emit(self, item: Json) -> None:
        """Ajoute un objet ; deux versions d'un même objet sont signalées, la première reste.

        Un objet de la base de management est commun à toutes les passerelles : s'il a été
        modifié pour une seule d'entre elles, l'export ne peut pas porter les deux versions.
        """
        uid = str(item["uid"])
        known = self.objects.setdefault(uid, item)
        if known != item:
            self.issue(
                Severity.BLOCKING,
                "object.diverging",
                f"Objet « {item['name']} » : versions différentes selon la passerelle ; seule la "
                "première est exportée.",
            )


def uid_of(element: NirElement) -> str:
    """Identifiant Check Point d'un élément, dérivé de son identifiant NIR s'il n'en a pas."""
    uid = element.vendor_extensions.get(EXT_UID)
    return uid if isinstance(uid, str) and uid else derived_uid(element.id)


def settings_of(extensions: dict[str, JsonValue]) -> dict[str, Any]:
    """Attributs conservés d'un élément."""
    settings = extensions.get(EXT_SETTINGS)
    return dict(settings) if isinstance(settings, dict) else {}
