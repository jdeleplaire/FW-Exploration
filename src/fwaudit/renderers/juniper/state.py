"""État de rendu Junos : lignes à écrire, noms et rapport (ADR-0019)."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.index import ContextIndex
from fwaudit.model.policy import Context
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.vendors.juniper import (
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_INHERITED,
    EXT_PREDEFINED,
    EXT_SOURCE,
    EXT_UNRESOLVED,
    command,
    labels_of,
    source_lines,
    split_command,
)
from fwaudit.vendors.provenance import digest

ANY: Final = "any"
MAX_NAME: Final = 63
MAX_COMMENT: Final = 200
_INVALID: Final = re.compile(r"[^\w.:/-]+", re.ASCII)
_RESERVED: Final = frozenset({"any", "any-ipv4", "any-ipv6", "global", "junos-host"})
Words = tuple[str, ...]
Facts = Mapping[Words, Words]
FactOf = Callable[[Words], Words | None]
_CREATED: Final = (EXT_IMPLICIT, EXT_PREDEFINED, EXT_UNRESOLVED)


class Section(IntEnum):
    """Ordre des commandes nouvelles."""

    SYSTEM = 1
    INTERFACE = 2
    ZONE = 3
    OBJECT = 4
    NAT = 5
    POLICY = 6
    ROUTE = 7


@dataclass(frozen=True)
class Line:
    """Commande à écrire.

    Attributes:
        text: commande.
        place: rang d'origine (ou intermédiaire), ``None`` pour une commande nouvelle.
        section: ordre des commandes nouvelles.
    """

    text: str
    place: float | None
    section: Section


@dataclass
class RenderState:
    """Lignes et points relevés, communs à tous les contextes d'un document."""

    issues: list[ConversionIssue] = field(default_factory=list)
    lines: list[Line] = field(default_factory=list)
    _seen: set[tuple[int, str]] = field(default_factory=set)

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

    def original(self, lines: Iterable[tuple[int, str]], section: Section) -> None:
        """Réécrit des lignes d'origine, une seule fois chacune."""
        for rank, text in lines:
            if (rank, text) not in self._seen:
                self._seen.add((rank, text))
                self.lines.append(Line(text, rank, section))

    def text(self) -> str:
        """Commandes ``set``, puis désactivations (elles exigent que leur cible existe)."""
        placed = sorted((x for x in self.lines if x.place is not None), key=lambda x: x.place or 0)
        fresh = sorted((x for x in self.lines if x.place is None), key=lambda x: x.section)
        ordered = [line.text for line in (*placed, *fresh)]
        ordered.sort(key=lambda text: text.startswith("deactivate "))
        return "\n".join(ordered)


@dataclass(frozen=True)
class Spot:
    """Où écrire un élément.

    Attributes:
        path: chemin de l'élément.
        section: section des commandes nouvelles.
        depth: longueur du chemin dans les lignes d'origine.
        place: place imposée ; sinon celle des lignes d'origine.
    """

    path: Words
    section: Section
    depth: int = 0
    place: float | None = None


@dataclass
class Output:
    """Écriture d'un contexte.

    Attributes:
        context: contexte rendu.
        state: lignes et rapport du document.
        prefix: chemin du système logique, vide pour l'instance principale.
        native: contexte lu dans une configuration Junos.
    """

    context: Context
    state: RenderState
    prefix: Words = ()
    native: bool = True
    elements: dict[str, NirElement] = field(default_factory=dict)
    labels: Mapping[str, JsonValue] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    interfaces: dict[str, str] = field(default_factory=dict)  # interface → nom Junos
    index: ContextIndex = field(init=False)

    def __post_init__(self) -> None:
        """Prépare les tables d'éléments."""
        self.elements = {e.id: e for e in iter_elements(self.context)}
        self.labels = labels_of(self.context)
        self.index = ContextIndex(self.context)

    # --- Écriture ------------------------------------------------------------------------------

    def unchanged(self, element: NirElement) -> bool:
        """Vrai si les lignes d'origine de l'élément décrivent encore ses faits."""
        extensions = element.vendor_extensions
        if EXT_SOURCE not in extensions:
            return False
        return extensions.get(EXT_DIGEST) == digest(element, self.labels)

    def original(self, element: NirElement, section: Section) -> None:
        """Réécrit les lignes d'origine d'un élément."""
        self.state.original(source_lines(element), section)

    def line(
        self,
        words: Sequence[str],
        section: Section,
        place: float | None = None,
        *,
        main: bool = False,
    ) -> None:
        """Écrit une commande ``set`` (``main`` : dans l'instance principale)."""
        text = command(words if main else (*self.prefix, *words))
        self.state.lines.append(Line(text, place, section))

    def deactivate(self, words: Sequence[str], section: Section) -> None:
        """Écrit une désactivation."""
        text = command((*self.prefix, *words), "deactivate")
        self.state.lines.append(Line(text, None, section))

    def merge(self, element: NirElement, spot: Spot, wanted: Facts, fact_of: FactOf) -> None:
        """Écrit un élément modifié ou nouveau.

        Une ligne d'origine est gardée si le NIR ne la décrit pas (``fact_of`` rend ``None``) ou si
        le fait qu'elle énonce est encore vrai ; les faits qu'aucune ligne n'énonce sont ajoutés.

        Args:
            element: élément à écrire.
            spot: chemin de l'élément, longueur de son chemin d'origine et place.
            wanted: faits voulus et fin de commande qui énonce chacun.
            fact_of: fait énoncé par la fin d'une ligne d'origine.
        """
        self.report_inherited(element)
        found: set[Words] = set()
        source = source_lines(element)
        for rank, text in source:
            verb, *words = split_command(text)
            tail = tuple(words[len(self.prefix) + spot.depth :])
            if verb == "deactivate":
                if tail or not getattr(element, "enabled", True):
                    self.deactivate((*spot.path, *tail), spot.section)
                continue
            fact = fact_of(tail)
            if fact is None or fact in wanted:
                self.line((*spot.path, *tail), spot.section, self._place(spot, rank))
                found.update([fact] if fact is not None else [])
        first = source[0][0] if source else None
        for fact, tail in wanted.items():
            if fact not in found:
                self.line((*spot.path, *tail), spot.section, self._place(spot, first))

    @staticmethod
    def _place(spot: Spot, rank: float | None) -> float | None:
        return spot.place if spot.place is not None else rank

    def report_inherited(self, element: NirElement) -> None:
        """Signale un élément modifié dont une partie vient encore d'un groupe."""
        if element.vendor_extensions.get(EXT_INHERITED):
            self.state.issue(
                Severity.WARNING,
                "groups.changed",
                f"« {element.name} » a été modifié mais hérite de groupes de configuration : ce "
                "qu'il en reçoit s'ajoute à ce qui est écrit ici. À vérifier.",
                element.id,
            )

    def silent(self, element: NirElement) -> bool:
        """Élément créé par l'analyse d'une configuration Junos : rien à écrire pour lui."""
        ext = element.vendor_extensions
        return EXT_SOURCE not in ext and any(k in ext for k in _CREATED)

    def path_of(self, element: NirElement) -> Words:
        """Mots de la première ligne d'origine d'un élément, sans verbe ni système logique."""
        source = source_lines(element)
        return split_command(source[0][1])[1 + len(self.prefix) :] if source else ()

    # --- Noms ----------------------------------------------------------------------------------

    def assign_names(self) -> None:
        """Noms Junos des objets, zones et plages horaires, uniques dans leur famille."""
        ctx = self.context
        addresses = (*ctx.addresses, *ctx.address_groups)
        families: tuple[Sequence[NirElement], ...] = (
            addresses,
            ctx.zones,
            (*ctx.services, *ctx.service_groups),
            ctx.schedules,
        )
        renamed = 0
        for family in families:
            used: set[str] = set()
            strict = family is not addresses
            for element in family:
                ext = element.vendor_extensions
                own = EXT_SOURCE in ext or bool(ext.get(EXT_PREDEFINED) or ext.get(EXT_UNRESOLVED))
                own = own and self.native
                name = (
                    element.name if own else distinct(clean_name(element.name, strict=strict), used)
                )
                renamed += not own and name != element.name
                used.add(name)
                self.names[element.id] = name
        if renamed and not self.native:
            self.state.issue(
                Severity.WARNING,
                "object.names",
                f"« {ctx.name} » : {renamed} nom(s) adapté(s) aux règles de nommage Junos.",
            )

    def name(self, element_id: str) -> str:
        """Nom Junos d'un élément."""
        element = self.elements.get(element_id)
        return self.names.get(element_id, element.name if element else element_id)


def clean_name(name: str, *, strict: bool = False) -> str:
    """Nom sans espace ni caractère réservé, distinct des noms prédéfinis.

    Args:
        name: nom d'origine.
        strict: remplace aussi « / » et « : », admis dans les seuls noms d'adresse.
    """
    if strict:
        name = re.sub(r"[/:]", "-", name)
    plain = unicodedata.normalize("NFKD", name.strip()).encode("ascii", "ignore").decode()
    cleaned = _INVALID.sub("_", plain)[:MAX_NAME] or "sans-nom"
    if cleaned in _RESERVED or cleaned.startswith("junos-") or not cleaned[0].isalnum():
        return f"x-{cleaned}"[:MAX_NAME]
    return cleaned


def distinct(name: str, used: Iterable[str]) -> str:
    """Nom non encore utilisé, suffixé au besoin."""
    candidate, number = name, 1
    while candidate in used:
        number += 1
        suffix = f"_{number}"
        candidate = name[: MAX_NAME - len(suffix)] + suffix
    return candidate


def text_words(text: str | None) -> str:
    """Commentaire sur une ligne, de longueur raisonnable."""
    return " ".join((text or "").split())[:MAX_COMMENT]


def places(elements: Sequence[NirElement]) -> list[float | None] | None:
    """Place de chaque élément d'une liste ordonnée, d'après ceux qui ont des lignes d'origine.

    Returns:
        Une place par élément (``None`` si aucun n'a d'origine), ou ``None`` si l'ordre d'origine
        n'est plus respecté : toute la liste est alors à réécrire à la suite.
    """
    ranks = [min((r for r, _ in source_lines(e)), default=None) for e in elements]
    known = [rank for rank in ranks if rank is not None]
    if known != sorted(set(known)):
        return None
    if not known:
        return [None] * len(elements)
    found: list[float | None] = []
    previous = known[0] - 0.5
    for rank in ranks:
        previous = rank if rank is not None else int(previous) + 0.5
        found.append(previous)
    return found
