"""État de rendu ASA : morceaux de configuration, noms et rapport (ADR-0018)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final

from pydantic import JsonValue

from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import ServiceGroup, ServiceObject
from fwaudit.model.policy import Context
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.vendors.cisco import (
    EXT_DIGEST,
    EXT_IMPLICIT,
    EXT_UNRESOLVED,
    labels_of,
    source_lines,
)
from fwaudit.vendors.provenance import digest

MAX_NAME: Final = 63
MAX_NAMEIF: Final = 47
_INVALID: Final = re.compile(r"[^\w.|/@&()+-]+", re.ASCII)


class Section(IntEnum):
    """Ordre des commandes : une définition précède ce qui la cite."""

    INTERFACE = 1
    SCHEDULE = 2
    OBJECT = 3
    GROUP = 4
    ACL = 5
    NAT = 6
    BINDING = 7
    ROUTE = 8
    ADMIN = 9


@dataclass(frozen=True)
class Chunk:
    """Texte à écrire.

    Attributes:
        text: une ou plusieurs lignes.
        rank: place d'origine, ``None`` pour un texte nouveau.
        section: nature, ``None`` si l'ordre est indifférent.
    """

    text: str
    rank: int | None = None
    section: Section | None = None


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
class Output:
    """Configuration d'un contexte en cours d'écriture.

    Attributes:
        context: contexte rendu.
        state: rapport.
        ftd: écrit la politique au format FTD (``advanced``, ``ifc``).
        native: document lu dans une configuration ASA ou FTD.
    """

    context: Context
    state: RenderState
    ftd: bool = False
    native: bool = True
    chunks: list[Chunk] = field(default_factory=list)
    claimed: set[str] = field(default_factory=set)  # blocs conservés déjà écrits
    names: dict[str, str] = field(default_factory=dict)
    nameifs: dict[str, str] = field(default_factory=dict)  # interface → nameif
    zone_nameifs: dict[str, list[str]] = field(default_factory=dict)  # zone → nameifs
    elements: dict[str, NirElement] = field(default_factory=dict)
    labels: Mapping[str, JsonValue] = field(default_factory=dict)
    _seen: set[tuple[int, str]] = field(default_factory=set)

    def __post_init__(self) -> None:
        """Prépare les tables de noms."""
        self.elements = {e.id: e for e in iter_elements(self.context)}
        self.labels = labels_of(self.context)

    # --- Écriture ------------------------------------------------------------------------------

    def unchanged(self, element: NirElement) -> bool:
        """Vrai si les lignes d'origine de l'élément décrivent encore ses faits."""
        stored = element.vendor_extensions.get(EXT_DIGEST)
        return bool(source_lines(element)) and stored == digest(element, self.labels)

    def original(self, element: NirElement, section: Section | None) -> None:
        """Réécrit les lignes d'origine d'un élément."""
        for rank, text in source_lines(element):
            if (rank, text) not in self._seen:
                self._seen.add((rank, text))
                self.chunks.append(Chunk(text, rank, section))

    def replace(self, element: NirElement, section: Section, text: str) -> None:
        """Écrit un texte régénéré, à la place d'origine s'il y en a une."""
        lines = source_lines(element)
        self.chunks.append(Chunk(text, lines[0][0] if lines else None, section))

    def new(self, section: Section, text: str) -> None:
        """Écrit un texte sans place d'origine."""
        self.chunks.append(Chunk(text, None, section))

    def text(self) -> str:
        """Lignes du contexte, dans un ordre que l'équipement accepte."""
        placed = sorted((c for c in self.chunks if c.rank is not None), key=lambda c: c.rank or 0)
        for chunk in sorted(
            (c for c in self.chunks if c.rank is None), key=lambda c: c.section or 0
        ):
            placed.insert(_slot(placed, chunk.section or Section.ADMIN), chunk)
        return "\n".join(chunk.text for chunk in placed)

    # --- Noms ----------------------------------------------------------------------------------

    def assign_names(self) -> None:
        """Noms ASA des objets : uniques, sans espace, longueur bornée."""
        used: set[str] = set()
        renamed = 0
        for table in (
            self.context.addresses,
            self.context.address_groups,
            self.context.services,
            self.context.service_groups,
            self.context.schedules,
        ):
            for element in table:
                if any(element.vendor_extensions.get(k) for k in (EXT_IMPLICIT, EXT_UNRESOLVED)):
                    continue  # jamais défini : écrit en clair, ou nom cité tel quel
                own = bool(source_lines(element))
                name = element.name if own else clean_name(element.name, MAX_NAME)
                if not own:
                    name = _distinct(name, used)
                    renamed += name != element.name
                used.add(name)
                self.names[element.id] = name
        if renamed:
            self.state.issue(
                Severity.WARNING,
                "object.names",
                f"« {self.context.name} » : {renamed} nom(s) d'objet adapté(s) aux règles de "
                "nommage ASA (sans espace, uniques entre objets et groupes).",
            )

    def assign_nameifs(self) -> None:
        """Nom (``nameif``) de chaque interface rattachée à une zone."""
        zones = {zone.id: zone.name for zone in self.context.zones}
        used: set[str] = set()
        for interface in self.context.interfaces:
            zone_id = interface.zone_id or next(
                (z.id for z in self.context.zones if interface.id in z.interface_ids), None
            )
            if zone_id is None or zone_id not in zones:
                continue
            name = _distinct(clean_name(zones[zone_id], MAX_NAMEIF), used)
            used.add(name)
            self.nameifs[interface.id] = name
            self.zone_nameifs.setdefault(zone_id, []).append(name)

    def name(self, element_id: str) -> str:
        """Nom ASA d'un élément."""
        element = self.elements.get(element_id)
        return self.names.get(element_id, element.name if element else element_id)

    def leaves(self, element_id: str) -> list[ServiceObject]:
        """Objets services d'un élément, groupes développés."""
        element = self.elements.get(element_id)
        if isinstance(element, ServiceObject):
            return [element]
        members = element.member_ids if isinstance(element, ServiceGroup) else ()
        return [leaf for member in members for leaf in self.leaves(member)]


def _slot(placed: list[Chunk], section: Section) -> int:
    """Place d'un texte nouveau : après la dernière commande qui doit le précéder."""
    comparable = [
        (index, chunk.section)
        for index, chunk in enumerate(placed)
        if chunk.section is not None and chunk.section is not Section.ADMIN
    ]
    before = [index for index, other in comparable if other <= section]
    if before:
        return before[-1] + 1
    after = [index for index, other in comparable if other > section]
    return after[0] if after else len(placed)


def clean_name(name: str, limit: int) -> str:
    """Nom sans espace ni caractère réservé."""
    return _INVALID.sub("_", name.strip())[:limit] or "sans-nom"


def _distinct(name: str, used: set[str]) -> str:
    """Nom non encore utilisé, suffixé au besoin."""
    candidate, number = name, 1
    while candidate in used:
        number += 1
        suffix = f"_{number}"
        candidate = name[: MAX_NAME - len(suffix)] + suffix
    return candidate
