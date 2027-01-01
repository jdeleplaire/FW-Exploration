"""Parcours d'un arbre PAN-OS avec suivi de ce qui a été compris.

Pourquoi : aucune perte silencieuse. Le parseur marque chaque nœud qu'il lit :

* **visité** : conteneur dont les enfants sont examinés un par un ;
* **consommé** : sous-arbre entièrement compris (feuille, liste de membres).

Un élément censé être unique (``<action>``, ``<nexthop>``…) qui apparaît plusieurs fois est
ambigu : aucune occurrence n'est interprétée, toutes restent conservées telles quelles.

Un nœud porteur d'attributs XML que le parseur ne sait pas restituer n'est jamais « compris » :
il reste conservé tel quel (seules les entrées des éléments NIR gardent leurs attributs, en
extension).

À la fin, :meth:`Walker.leftovers` parcourt l'arbre : tout enfant d'un nœud visité qui n'est ni
visité ni consommé devient un bloc non analysé, conservé tel quel avec son chemin structuré.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from fwaudit.core import xml
from fwaudit.core.deadline import check_deadline
from fwaudit.core.xml import Element
from fwaudit.vendors.paloalto import YES

#: Chemin structuré : suite de (balise, valeur de l'attribut name ou None).
PathStep = tuple[str, str | None]


def path_steps(element: Element) -> tuple[PathStep, ...]:
    """Chemin structuré de ``element`` depuis la racine (les noms peuvent contenir « / »)."""
    steps: list[PathStep] = []
    node: Element | None = element
    while node is not None:
        steps.append((str(node.tag), node.get("name")))
        node = node.getparent()
    return tuple(reversed(steps))


@dataclass
class Walker:
    """Suivi des nœuds visités et consommés d'un arbre XML.

    Attributes:
        root: racine du document.
    """

    root: Element
    rejected: list[Element] = field(default_factory=list)
    _visited: set[Element] = field(default_factory=set)
    _consumed: set[Element] = field(default_factory=set)

    def __post_init__(self) -> None:
        """La racine est toujours visitée."""
        self._visited.add(self.root)

    def visit(self, element: Element) -> Element:
        """Marque ``element`` comme conteneur examiné et le retourne."""
        check_deadline()
        self._visited.add(element)
        return element

    def consume(self, element: Element) -> Element:
        """Marque ``element`` comme entièrement compris et le retourne."""
        self._consumed.add(element)
        return element

    def release(self, element: Element) -> None:
        """Annule les marques posées sur ``element`` et ses descendants.

        Sert quand une entrée se révèle invalide : elle redevient un bloc non analysé.
        """
        for node in element.iter():
            self._visited.discard(node)
            self._consumed.discard(node)

    @staticmethod
    def single(parent: Element, tag: str) -> Element | None:
        """Unique enfant ``tag`` de ``parent`` ; ``None`` s'il est absent ou répété (ambigu)."""
        found = parent.findall(tag)
        return found[0] if len(found) == 1 else None

    def child(self, parent: Element, tag: str) -> Element | None:
        """Unique enfant ``tag`` de ``parent``, marqué visité (``None`` s'il a des attributs)."""
        found = self.single(parent, tag)
        return self.visit(found) if found is not None and not found.attrib else None

    def path(self, parent: Element, *tags: str) -> Element | None:
        """Descend le long de ``tags`` en marquant chaque niveau visité."""
        node: Element | None = parent
        for tag in tags:
            if node is None:
                return None
            node = self.child(node, tag)
        return node

    def text(self, parent: Element, tag: str) -> str | None:
        """Texte de l'unique enfant ``tag`` (consommé), sans blancs de bord."""
        found = self.single(parent, tag)
        if found is None or found.attrib:
            return None
        self.consume(found)
        return (found.text or "").strip()

    def flag(self, parent: Element, tag: str) -> bool | None:
        """Valeur booléenne (``yes``/``no``) de l'unique enfant ``tag``, ou ``None`` si absent."""
        value = self.text(parent, tag)
        return None if value is None else value == YES

    @classmethod
    def readable_members(cls, parent: Element, tag: str) -> bool:
        """Vrai si ``tag`` est unique, sans attribut, et ne contient que des membres non vides."""
        found = cls.single(parent, tag)
        if found is None or any(node.attrib for node in found.iter()):
            return False
        children = list(found)
        return all(c.tag == "member" and (c.text or "").strip() for c in children)

    def members(self, parent: Element, tag: str) -> list[str] | None:
        """Textes des ``<member>`` sous l'enfant ``tag``, ou ``None`` s'il est absent ou illisible.

        Illisible : répété, porteur d'attributs, ou contenant autre chose que des membres non
        vides. L'appelant ne doit jamais lire ``None`` comme « any » sans vérifier la présence.
        """
        found = self.single(parent, tag)
        if found is None or not self.readable_members(parent, tag):
            return None
        container = self.visit(found)
        values: list[str] = []
        for member in container.findall("member"):
            self.consume(member)
            values.append((member.text or "").strip())
        return values

    def entries(
        self, parent: Element | None, tag: str | None = None, *, attributes: bool = False
    ) -> Iterator[Element]:
        """Les ``<entry>`` sous ``parent`` (ou sous son enfant ``tag``), marquées visitées.

        Une entrée sans nom, portant le nom d'une entrée précédente du même conteneur, ou
        portant d'autres attributs que ``name`` (sauf si ``attributes`` : l'appelant les
        conserve), n'est pas rendue : elle reste un bloc non analysé (voir :attr:`rejected`).
        """
        container = parent if tag is None or parent is None else self.child(parent, tag)
        if container is None:
            return
        seen: set[str] = set()
        for entry in container.findall("entry"):
            name = entry.get("name")
            extra = set(entry.attrib) - {"name"}
            if not name or name in seen or (extra and not attributes):
                self.rejected.append(entry)
                continue
            seen.add(name)
            yield self.visit(entry)

    def unread(self, parent: Element, ignored: frozenset[str] = frozenset()) -> list[Element]:
        """Enfants de ``parent`` que rien n'a lus, hors balises ``ignored``."""
        return [
            child
            for child in parent
            if child not in self._visited
            and child not in self._consumed
            and str(child.tag) not in ignored
        ]

    def leftovers(self) -> Iterator[tuple[Element, Element]]:
        """Couples (parent, enfant) non compris, en ordre de document."""
        stack: list[Element] = [self.root]
        while stack:
            node = stack.pop()
            pending: list[Element] = []
            for child in node:
                if child in self._consumed:
                    continue
                if child in self._visited:
                    pending.append(child)
                else:
                    yield node, child
            stack.extend(reversed(pending))


def fragment(element: Element) -> str:
    """Sérialisation compacte et canonique d'un fragment (blancs retirés à la lecture)."""
    return xml.to_text(element, pretty=False).strip()


def extra_attributes(element: Element) -> dict[str, str]:
    """Attributs XML autres que ``name`` (ex. ``uuid`` d'une règle)."""
    return {str(key): str(value) for key, value in element.attrib.items() if key != "name"}
