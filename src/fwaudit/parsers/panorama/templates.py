"""Superposition des templates Panorama et résolution des variables (ADR-0015).

Un template porte une section ``<config>`` de même forme qu'une configuration de pare-feu. Pour
un pare-feu, les couches de sa pile sont superposées en une configuration unique, que le parseur
PAN-OS analyse ensuite comme celle d'un pare-feu autonome.

La superposition recopie les nœuds : chaque copie garde le lien vers son nœud d'origine, pour que
les références d'origine du NIR désignent le fichier importé (ligne, chemin dans le template).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field

from fwaudit.core.xml import Element

#: Préfixe d'un nom de variable de template.
VARIABLE_PREFIX = "$"


@dataclass
class Overlay:
    """Configuration superposée d'un pare-feu.

    Attributes:
        root: racine ``<config>`` recopiée.
        origins: nœud d'origine de chaque nœud recopié.
        masked: nombre d'éléments d'une couche remplacés par une couche plus prioritaire.
    """

    root: Element
    origins: dict[Element, Element] = field(default_factory=dict)
    masked: int = 0

    def copy_of(self, node: Element) -> Element:
        """Copie profonde de ``node`` dont chaque nœud est relié à son original."""
        duplicate = copy.deepcopy(node)
        for original, clone in zip(node.iter(), duplicate.iter(), strict=True):
            self.origins[clone] = self.origins.get(original, original)
        return duplicate


def _key(node: Element) -> tuple[str, str | None]:
    """Identité d'un nœud parmi ses frères : balise et nom d'entrée."""
    return str(node.tag), node.get("name")


def _atomic(node: Element) -> bool:
    """Vrai si ``node`` se remplace en bloc : feuille, ou liste de membres."""
    children = list(node)  # l'analyseur durci retire commentaires et instructions de traitement
    return not children or all(child.tag == "member" for child in children)


def _apply(overlay: Overlay, target: Element, layer: Element) -> None:
    """Superpose ``layer`` (prioritaire) sur ``target``, en place."""
    for child in layer:
        key = _key(child)
        match = next((node for node in target if _key(node) == key), None)
        if match is None:
            target.append(overlay.copy_of(child))
        elif _atomic(child) or _atomic(match):
            target.replace(match, overlay.copy_of(child))
            overlay.masked += 1
        else:
            overlay.origins[match] = child  # redéfini par la couche prioritaire : elle fait foi
            _apply(overlay, match, child)


def superpose(configs: tuple[Element, ...]) -> Overlay:
    """Superpose des sections ``<config>``, la plus prioritaire en premier.

    Raises:
        ValueError: aucune couche.
    """
    if not configs:
        raise ValueError("aucune couche de template")
    *higher, lowest = configs
    overlay = Overlay(root=copy.deepcopy(lowest))
    for original, clone in zip(lowest.iter(), overlay.root.iter(), strict=True):
        overlay.origins[clone] = original
    for layer in reversed(higher):
        _apply(overlay, overlay.root, layer)
    return overlay


def read_variables(sections: tuple[Element, ...]) -> dict[str, str]:
    """Valeurs des variables, la section la plus prioritaire l'emportant.

    Une variable s'écrit ``<entry name="$nom"><type><genre>valeur</genre></type></entry>``.
    """
    values: dict[str, str] = {}
    for section in sections:
        for entry in section.findall("entry"):
            name = entry.get("name", "")
            typed = entry.find("type")
            kinds = list(typed) if typed is not None else []
            value = next((child.text for child in kinds if child.text), None)
            if name.startswith(VARIABLE_PREFIX) and value is not None:
                values.setdefault(name, value.strip())
    return values


def substitute(overlay: Overlay, values: dict[str, str]) -> list[str]:
    """Remplace les variables (texte ou nom d'entrée) par leur valeur.

    Returns:
        Les variables citées sans valeur, triées (laissées telles quelles).
    """
    missing: set[str] = set()
    for node in overlay.root.iter():
        text = (node.text or "").strip()
        if text.startswith(VARIABLE_PREFIX):
            if text in values:
                node.text = values[text]
            else:
                missing.add(text)
        name = node.get("name", "")
        if name.startswith(VARIABLE_PREFIX):
            if name in values:
                node.set("name", values[name])
            else:
                missing.add(name)
    return sorted(missing)
