"""Provenance des éléments et des valeurs PAN-OS.

Trois sources, de la plus précise à la plus générale :

* les attributs que le pare-feu ajoute à une configuration fusionnée (``ptpl``, ``src``, ``loc``),
  retirés de l'arbre avant l'analyse et conservés à part ;
* pour un export Panorama, le nœud d'origine de chaque nœud des templates superposés ;
* le chemin du nœud dans le fichier.

Les attributs de suivi des modifications (``dirtyId``, ``admin``, ``time``) décrivent qui a édité
une configuration candidate : ils ne configurent rien et sont retirés.
"""

from __future__ import annotations

from typing import Final

from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, OriginLevel
from fwaudit.parsers.paloalto.walker import PathStep

TEMPLATE_ATTRIBUTE: Final = "ptpl"
SOURCE_ATTRIBUTE: Final = "src"
LOCATION_ATTRIBUTE: Final = "loc"
TRACKING_MARK: Final = "dirtyId"
TRACKING_ATTRIBUTES: Final = (TRACKING_MARK, "admin", "time")

#: Conteneurs Panorama : leurs entrées l'emportent sur tout niveau rencontré plus bas.
_CONTAINERS: Final[dict[str, OriginLevel]] = {
    "device-group": OriginLevel.DEVICE_GROUP,
    "template": OriginLevel.TEMPLATE,
    "template-stack": OriginLevel.TEMPLATE_STACK,
}


def _declared(element: Element) -> Origin | None:
    """Provenance déclarée par les attributs d'un nœud, attributs retirés."""
    template = element.attrib.pop(TEMPLATE_ATTRIBUTE, None)
    element.attrib.pop(SOURCE_ATTRIBUTE, None)
    location = element.attrib.pop(LOCATION_ATTRIBUTE, None)
    if template:
        return Origin(level=OriginLevel.TEMPLATE, name=str(template), pushed=True)
    if location == "shared":
        return Origin(level=OriginLevel.SHARED, pushed=True)
    if location:
        return Origin(level=OriginLevel.DEVICE_GROUP, name=str(location), pushed=True)
    return None


def read_metadata(root: Element) -> tuple[dict[Element, Origin], int]:
    """Retire les attributs de provenance et de suivi.

    Returns:
        La provenance déclarée par nœud, et le nombre de nœuds portant un suivi de modification.
    """
    declared: dict[Element, Origin] = {}
    tracked = 0
    for element in root.iter():
        if not element.attrib:
            continue
        if TRACKING_MARK in element.attrib:
            tracked += 1
            for name in TRACKING_ATTRIBUTES:
                element.attrib.pop(name, None)
        origin = _declared(element)
        if origin is not None:
            declared[element] = origin
    return declared, tracked


def from_path(steps: tuple[PathStep, ...], *, managed: bool) -> Origin:
    """Provenance d'après le chemin (``managed`` : export Panorama)."""
    tags = [tag for tag, _ in steps]
    for index, (tag, name) in enumerate(steps[1:], start=1):
        if tag == "entry" and tags[index - 1] in _CONTAINERS:
            return Origin(level=_CONTAINERS[tags[index - 1]], name=name, pushed=True)
    if "panorama" in tags[1:3]:
        return Origin(level=OriginLevel.PANORAMA, pushed=True)
    if tags[1:2] == ["shared"]:
        return Origin(level=OriginLevel.SHARED, pushed=managed)
    if managed:
        return Origin(level=OriginLevel.PANORAMA)
    if tags[3:5] == ["vsys", "entry"]:
        return Origin(level=OriginLevel.VSYS, name=steps[4][1])
    return Origin(level=OriginLevel.DEVICE)
