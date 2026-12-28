"""Résultat d'une conversion : rapport des pertes et comparaison règle à règle (ADR-0020).

Le résultat est enregistré en JSON et revalidé à chaque lecture. Les règles y figurent sous une
forme d'affichage (:class:`RuleView`) : la page de comparaison et les rapports n'ont ainsi besoin
ni du NIR d'origine, ni de relire la configuration produite.
"""

from __future__ import annotations

from collections import Counter
from enum import StrEnum

from fwaudit.model.base import NirModel, Vendor
from fwaudit.model.report import ConversionReport, Severity


class Status(StrEnum):
    """Devenir d'une règle, de la conversion fidèle à la plus éloignée."""

    IDENTICAL = "identical"
    MODIFIED = "modified"
    RESTRICTED = "restricted"
    UNVERIFIED = "unverified"
    WIDENED = "widened"
    DISABLED = "disabled"
    MISSING = "missing"
    ADDED = "added"


class RuleView(NirModel):
    """Règle prête à être affichée ; les listes « any » valent ``("any",)``.

    Attributes:
        name: nom de la règle.
        enabled: règle active.
        action: action de filtrage, ou nature de la traduction pour une règle NAT.
        cells: critères affichés, dans l'ordre des colonnes (libellé, valeurs).
    """

    name: str
    enabled: bool
    action: str
    cells: tuple[tuple[str, tuple[str, ...]], ...]


class RuleComparison(NirModel):
    """Une règle d'origine et les règles qui la remplacent.

    Attributes:
        status: devenir de la règle.
        opens: du trafic refusé à l'origine pourrait être accepté.
        source: règle d'origine, absente pour une règle ajoutée.
        targets: règles converties (plusieurs pour une cible à politique par interface).
        differences: écarts constatés, en clair.
    """

    status: Status
    opens: bool = False
    source: RuleView | None = None
    targets: tuple[RuleView, ...] = ()
    differences: tuple[str, ...] = ()


class ContextComparison(NirModel):
    """Comparaison d'un contexte (vsys, VDOM, contexte ASA…).

    Attributes:
        source: nom du contexte d'origine.
        target: nom du contexte converti, s'il a été retrouvé.
        rules: règles de sécurité, dans l'ordre d'origine puis règles ajoutées.
        nat_rules: règles NAT, de même.
        counts: nombre d'éléments par nature (libellé, origine, converti).
        notes: écarts portant sur le contexte entier (ordre, action finale, routes).
    """

    source: str
    target: str | None = None
    rules: tuple[RuleComparison, ...] = ()
    nat_rules: tuple[RuleComparison, ...] = ()
    counts: tuple[tuple[str, int, int], ...] = ()
    notes: tuple[str, ...] = ()


class ConversionResult(NirModel):
    """Résultat complet d'une conversion, hors texte de la configuration produite.

    Attributes:
        device: nom de l'équipement converti.
        source_vendor: constructeur d'origine.
        target_vendor: constructeur visé.
        filename: nom proposé pour la configuration.
        media_type: type MIME de la configuration.
        sha256: empreinte du texte produit.
        report: pertes et points à reprendre.
        contexts: comparaison par contexte.
    """

    device: str
    source_vendor: Vendor
    target_vendor: Vendor
    filename: str
    media_type: str
    sha256: str
    report: ConversionReport
    contexts: tuple[ContextComparison, ...] = ()

    def summary(self) -> dict[str, int]:
        """Points du rapport par criticité."""
        counts = Counter(issue.severity for issue in self.report.issues)
        return {severity.value: counts[severity] for severity in Severity}

    def statuses(self) -> dict[Status, int]:
        """Règles de sécurité et NAT par devenir."""
        counts = Counter(r.status for c in self.contexts for r in (*c.rules, *c.nat_rules))
        return {status: counts[status] for status in Status}
