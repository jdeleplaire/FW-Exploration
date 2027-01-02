"""Configuration propre d'un pare-feu géré, lue en complément de l'export Panorama.

L'export Panorama fait foi pour ce que la console pousse. Une copie de la politique poussée peut
figurer dans le fichier du pare-feu, peut-être plus ancienne : elle est mise de côté et signalée.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.core.xml import Element
from fwaudit.model.base import Origin
from fwaudit.model.report import Severity
from fwaudit.parsers.paloalto.builder import ParseState
from fwaudit.parsers.paloalto.parser import load_metadata
from fwaudit.parsers.paloalto.pushed import PUSHED
from fwaudit.parsers.paloalto.secrets import mask_secrets


@dataclass(frozen=True)
class LocalConfig:
    """Configuration propre d'un pare-feu, secrets masqués.

    Attributes:
        root: racine ``<config>``.
        filename: nom du fichier importé, archive comprise.
        declared: provenance déclarée par les attributs d'une configuration fusionnée.
        masked: nombre de secrets remplacés.
    """

    root: Element
    filename: str
    declared: dict[Element, Origin] = field(default_factory=dict)
    masked: int = 0

    @property
    def version(self) -> str | None:
        """Version PAN-OS de la configuration."""
        return self.root.get("version")

    def vsys(self) -> list[str]:
        """Noms des vsys, dans l'ordre du document."""
        entries = self.root.findall("devices/entry/vsys/entry")
        return list(dict.fromkeys(name for e in entries if (name := e.get("name"))))


def read_root(data: bytes, max_elements: int) -> Element:
    """Arbre d'une configuration PAN-OS, sans blancs.

    Raises:
        ValidationError: document invalide ou hostile, ou autre racine que ``<config>``.
    """
    root = xml.parse_bytes(data, max_elements=max_elements)
    if root.tag != "config":
        msg = "racine <config> attendue"
        raise ValidationError(msg)
    xml.strip_whitespace(root)
    return root


def read_local(state: ParseState, root: Element, filename: str, label: str) -> LocalConfig:
    """Prépare la configuration du pare-feu ``label`` ; les points relevés vont à ``state``."""
    masked = mask_secrets(root, state.fingerprint_key)
    scratch = ParseState(state.walker, filename, state.fingerprint_key, state.issues)
    load_metadata(scratch, root)
    copies = [node for path in (PUSHED, f"policy/{PUSHED}") for node in root.findall(path)]
    for node in copies:
        parent = node.getparent()
        if parent is not None:
            parent.remove(node)
    if copies:
        state.issue(
            Severity.INFO,
            "panorama.pushed-copy",
            f"Pare-feu « {label} » : son fichier contient une copie de la politique poussée. "
            "Celle de l'export Panorama est analysée à la place ; elle peut ne pas avoir encore "
            "été poussée.",
        )
    return LocalConfig(root, filename, scratch.declared, masked)
