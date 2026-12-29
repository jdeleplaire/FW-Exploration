"""État de rendu FortiOS : rapport et table des noms d'un contexte (ADR-0016)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import AddressGroup, AddressObject, RefList
from fwaudit.model.policy import Context
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.vendors.fortinet import EXT_FAMILY, FAMILY_IPV6


@dataclass
class RenderState:
    """Points relevés pendant le rendu."""

    issues: list[ConversionIssue] = field(default_factory=list)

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


@dataclass
class Names:
    """Éléments d'un contexte, par identifiant."""

    elements: dict[str, NirElement]

    @classmethod
    def of(cls, context: Context) -> Names:
        """Table des éléments du contexte."""
        return cls({element.id: element for element in iter_elements(context)})

    def name(self, element_id: str) -> str:
        """Nom de l'élément ``element_id`` (l'identifiant lui-même s'il est inconnu)."""
        element = self.elements.get(element_id)
        return element.name if element is not None else element_id

    def names(self, refs: RefList) -> list[str]:
        """Noms d'une liste de références (vide pour « any »)."""
        return [] if refs == "any" else [self.name(ref) for ref in refs]

    def is_ipv6(self, element_id: str) -> bool:
        """Vrai si l'élément est un objet ou groupe IPv6."""
        element = self.elements.get(element_id)
        if element is None:
            return False
        if element.vendor_extensions.get(EXT_FAMILY) == FAMILY_IPV6:
            return True
        if isinstance(element, AddressGroup):
            return any(self.is_ipv6(member) for member in element.member_ids)
        return isinstance(element, AddressObject) and is_ipv6_value(element.value)


def is_ipv6_value(value: str | None) -> bool:
    """Vrai si ``value`` est une adresse ou un réseau IPv6."""
    if not value:
        return False
    try:
        return ipaddress.ip_network(value, strict=False).version == 6  # noqa: PLR2004
    except ValueError:
        return False
