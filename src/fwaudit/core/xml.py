"""Point d'entrée unique vers lxml : lecture sûre et construction de documents XML.

Pourquoi un module unique : les fichiers importés sont hostiles. Toute lecture
XML passe par :func:`safe_parser`, configuré contre les attaques XXE (entités externes, accès
réseau) et l'explosion d'entités (« billion laughs »). Un test d'architecture vérifie qu'aucun
autre module n'importe lxml.

Politique : un document contenant une déclaration ``<!DOCTYPE`` est **refusé**. Aucune
configuration de pare-feu supportée n'en contient ; en refuser la présence ferme d'un coup les
entités internes, externes et paramétriques, sans dépendre des réglages de libxml2.
"""

from __future__ import annotations

from typing import Final

from lxml import etree

from fwaudit.core.deadline import check_deadline
from fwaudit.core.errors import ValidationError

#: Type d'un élément XML, réexporté pour que les parseurs n'importent pas lxml.
Element = etree._Element

#: Profondeur d'imbrication maximale acceptée (une configuration PAN-OS dépasse rarement 15).
MAX_DEPTH: Final = 64
#: Nombre maximal d'éléments par défaut, et taille des blocs lus entre deux contrôles du délai.
MAX_ELEMENTS: Final = 3_000_000
FEED_CHUNK: Final = 1024 * 1024


def safe_parser() -> etree.XMLParser[etree._Element]:
    """Construit un analyseur XML durci.

    Returns:
        Un analyseur sans résolution d'entités, sans DTD, sans réseau et sans arbre géant.
    """
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        huge_tree=False,
        load_dtd=False,
        dtd_validation=False,
        remove_comments=True,
        remove_pis=True,
    )


def parse_bytes(data: bytes, *, max_elements: int = MAX_ELEMENTS) -> Element:
    """Analyse un document XML hostile et retourne son élément racine.

    Args:
        data: Contenu brut du fichier.
        max_elements: Nombre maximal d'éléments, vérifié avant toute construction de l'arbre.

    Returns:
        L'élément racine.

    Raises:
        ValidationError: si le document est mal formé, déclare un DOCTYPE est trop profond ou trop
            volumineux, ou si le délai d'analyse est dépassé.
    """
    # Contrôle rapide avant analyse ; la vérification après analyse couvre les autres encodages.
    if b"<!DOCTYPE" in data:
        msg = "document XML refusé : déclaration DOCTYPE interdite"
        raise ValidationError(msg)
    # Majorant : chaque élément s'ouvre par un « < » (et se ferme souvent par un second).
    if data.count(b"<") > 2 * max_elements:
        msg = f"document XML refusé : plus de {max_elements} éléments"
        raise ValidationError(msg)
    parser = safe_parser()
    try:
        for start in range(0, len(data), FEED_CHUNK):
            check_deadline()
            parser.feed(data[start : start + FEED_CHUNK])
        root = parser.close()
    except etree.XMLSyntaxError as exc:
        msg = f"document XML mal formé (ligne {exc.lineno})"
        raise ValidationError(msg) from None
    if root.getroottree().docinfo.doctype:
        msg = "document XML refusé : déclaration DOCTYPE interdite"
        raise ValidationError(msg)
    _check_depth(root)
    return root


def _check_depth(root: Element) -> None:
    """Refuse un arbre plus profond que :data:`MAX_DEPTH` (parcours itératif, sans récursion)."""
    stack: list[tuple[Element, int]] = [(root, 1)]
    while stack:
        check_deadline()
        element, depth = stack.pop()
        if depth > MAX_DEPTH:
            msg = f"document XML refusé : profondeur supérieure à {MAX_DEPTH}"
            raise ValidationError(msg)
        stack.extend((child, depth + 1) for child in element)


def new_element(tag: str, text: str | None = None, **attributes: str) -> Element:
    """Crée un élément isolé.

    Args:
        tag: Nom de la balise.
        text: Texte éventuel.
        **attributes: Attributs XML.

    Returns:
        Le nouvel élément.
    """
    element = etree.Element(tag, attrib=attributes)
    element.text = text
    return element


def sub_element(parent: Element, tag: str, text: str | None = None, **attributes: str) -> Element:
    """Crée un élément enfant de ``parent``, ajouté en dernière position.

    Args:
        parent: Élément parent.
        tag: Nom de la balise.
        text: Texte éventuel.
        **attributes: Attributs XML.

    Returns:
        Le nouvel élément.
    """
    element = etree.SubElement(parent, tag, attrib=attributes)
    element.text = text
    return element


def to_text(element: Element, *, pretty: bool = True) -> str:
    """Sérialise un élément en texte Unicode, sans déclaration XML.

    Args:
        element: Élément à sérialiser.
        pretty: Indente le résultat (après suppression des blancs existants).

    Returns:
        Le XML sérialisé.
    """
    if pretty:
        etree.indent(element, space="  ")
    return etree.tostring(element, encoding="unicode")


def strip_whitespace(element: Element) -> None:
    """Supprime les textes et queues composés uniquement de blancs (avant réindentation)."""
    for node in element.iter():
        if node.text is not None and not node.text.strip():
            node.text = None
        if node.tail is not None and not node.tail.strip():
            node.tail = None


def source_line(element: Element) -> int | None:
    """Numéro de ligne de l'élément dans le fichier d'origine, s'il est connu."""
    line = element.sourceline
    return int(line) if line is not None else None


def path_of(element: Element) -> str:
    """Chemin XPath lisible de l'élément, avec les attributs ``name`` comme prédicats.

    Example:
        ``/config/devices/entry[@name='localhost.localdomain']/vsys``
    """
    parts: list[str] = []
    node: Element | None = element
    while node is not None:
        name = node.get("name")
        tag = str(node.tag)
        parts.append(f"{tag}[@name='{name}']" if name is not None else tag)
        node = node.getparent()
    return "/" + "/".join(reversed(parts))
