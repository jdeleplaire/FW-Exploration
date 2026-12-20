"""Construction de l'arbre XML PAN-OS : utilitaires et table des noms d'un contexte."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from pydantic import JsonValue

from fwaudit.core import xml
from fwaudit.core.xml import Element
from fwaudit.model.base import NirElement
from fwaudit.model.document import iter_elements
from fwaudit.model.objects import RefList
from fwaudit.model.policy import Context
from fwaudit.model.report import ConversionIssue, Severity
from fwaudit.vendors.paloalto import ANY, EXT_ATTRIBUTES


def child(parent: Element, tag: str, name: str | None = None) -> Element:
    """Premier enfant ``tag`` (et de nom ``name``) de ``parent``, créé s'il n'existe pas."""
    for node in parent.findall(tag):
        if node.get("name") == name:
            return node
    return (
        xml.sub_element(parent, tag, name=name)
        if name is not None
        else xml.sub_element(parent, tag)
    )


def path(parent: Element, *tags: str) -> Element:
    """Descend (en les créant) les conteneurs ``tags`` sous ``parent``."""
    node = parent
    for tag in tags:
        node = child(node, tag)
    return node


def ensure_steps(root: Element, steps: Sequence[JsonValue]) -> Element | None:
    """Élément désigné par un chemin structuré ``[[balise, nom], …]``, créé au besoin.

    Returns:
        L'élément, ou ``None`` si le chemin est mal formé ou ne part pas de la racine.
    """
    if not steps or not _step(steps[0]) or _step(steps[0]) != (str(root.tag), None):
        return None
    node = root
    for raw in steps[1:]:
        step = _step(raw)
        if step is None:
            return None
        node = child(node, step[0], step[1])
    return node


def _step(raw: JsonValue) -> tuple[str, str | None] | None:
    """Étape de chemin validée."""
    if not isinstance(raw, list) or len(raw) != 2 or not isinstance(raw[0], str):  # noqa: PLR2004
        return None
    name = raw[1]
    if name is not None and not isinstance(name, str):
        return None
    return raw[0], name


def text(parent: Element, tag: str, value: str | None) -> None:
    """Ajoute ``<tag>value</tag>`` si ``value`` n'est pas ``None``."""
    if value is not None:
        xml.sub_element(parent, tag, value)


def members(parent: Element, tag: str, values: Iterable[str]) -> Element:
    """Ajoute ``<tag><member>…</member>…</tag>``."""
    container = xml.sub_element(parent, tag)
    for value in values:
        xml.sub_element(container, "member", value)
    return container


def entry(parent: Element, element: NirElement, *, description: bool = True) -> Element:
    """Entrée ``<entry name=…>`` d'un élément, avec attributs d'origine, description et tags."""
    raw = element.vendor_extensions.get(EXT_ATTRIBUTES)
    attributes = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    node = xml.sub_element(parent, "entry", name=element.name, **attributes)
    if description:
        text(node, "description", element.comment)
    if element.tags:
        members(node, "tag", element.tags)
    return node


@dataclass
class Names:
    """Noms des éléments d'un contexte, par identifiant (pour écrire les références).

    Attributes:
        context: contexte.
    """

    context: Context
    _names: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        """Indexe tous les éléments du contexte."""
        self._names = {e.id: e.name for e in iter_elements(self.context)}

    def of(self, element_id: str) -> str:
        """Nom de l'élément ``element_id`` (identifiant brut si inconnu)."""
        return self._names.get(element_id, element_id)

    def refs(self, values: RefList) -> list[str]:
        """Membres PAN-OS d'une liste de références (« any » explicite)."""
        if values == "any":
            return [ANY]
        return [self.of(value) for value in values]


@dataclass
class RenderState:
    """Points relevés pendant le rendu.

    Attributes:
        issues: points du rapport.
    """

    issues: list[ConversionIssue] = field(default_factory=list)

    def issue(
        self, severity: Severity, feature: str, explanation: str, element_id: str | None = None
    ) -> None:
        """Ajoute un point au rapport."""
        self.issues.append(
            ConversionIssue(
                element_id=element_id, feature=feature, severity=severity, explanation=explanation
            )
        )
