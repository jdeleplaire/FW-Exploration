"""Lecture sans perte d'une partie connue de la configuration, valeur par valeur.

Une valeur garde son chemin et sa provenance ; elle est affichable, cherchable et contrôlable sans
être interprétée. Un fragment que cette forme ne sait pas restituer exactement (attributs, éléments
répétés, texte mêlé à des balises) n'est pas lu : il reste un bloc non analysé.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Final

from fwaudit.core.deadline import check_deadline
from fwaudit.core.xml import Element
from fwaudit.model.base import Origin, Path, Setting
from fwaudit.parsers.paloalto.builder import ParseState
from fwaudit.parsers.paloalto.walker import PathStep, path_steps

_RULEBASES: Final = ("rulebase", "pre-rulebase", "post-rulebase")
_OTHER_POLICIES: Final = (
    "application-override",
    "authentication",
    "captive-portal",
    "decryption",
    "dos",
    "network-packet-broker",
    "pbf",
    "qos",
    "sdwan",
    "tunnel-inspect",
)
_DEVICE_SECTIONS: Final = (
    ("deviceconfig", "high-availability"),
    ("deviceconfig", "setting"),
    ("deviceconfig", "system"),
    *(
        ("network", tag)
        for tag in (
            "dhcp",
            "dns-proxy",
            "ike",
            "interface",
            "lldp",
            "logical-router",
            "profiles",
            "qos",
            "tunnel",
            "virtual-router",
            "virtual-wire",
            "vlan",
        )
    ),
)
_SCOPE_SECTIONS: Final = (
    "admin-role",
    "authentication-profile",
    "authentication-sequence",
    "botnet",
    "captive-portal",
    "certificate",
    "certificate-profile",
    "display-name",
    "dns-proxy",
    "dynamic-user-group",
    "email-scheduler",
    "global-protect",
    "group-mapping",
    "import",
    "local-user-database",
    "log-settings",
    "ocsp-responder",
    "pdf-summary-report",
    "region",
    "report-group",
    "reports",
    "response-page",
    "scep",
    "server-profile",
    "setting",
    "ssl-decrypt",
    "ssl-tls-service-profile",
    "tag",
    "threats",
    "ts-agent",
    "user-id-agent",
    "user-id-collector",
    "vm-info-source",
    "zone",
)
#: Parties connues de la configuration, par suite de balises depuis leur conteneur.
SECTIONS: Final[frozenset[tuple[str, ...]]] = frozenset(
    (
        ("mgt-config",),
        *_DEVICE_SECTIONS,
        *((tag,) for tag in _SCOPE_SECTIONS),
        *((base, policy) for base in _RULEBASES for policy in _OTHER_POLICIES),
    )
)
#: Préfixes de chemin qui ne comptent pas : conteneurs d'équipement, de vsys, de device group.
_ENTRY_CONTAINERS: Final = frozenset({"devices", "vsys", "device-group"})


def _scope_length(steps: tuple[PathStep, ...]) -> int:
    """Nombre d'étapes qui mènent au conteneur (équipement, vsys, ``shared``…)."""
    index = 1
    if steps[1:2] and steps[1][0] == "shared":
        return 2
    while (
        index + 1 < len(steps)
        and steps[index][0] in _ENTRY_CONTAINERS
        and steps[index + 1][0] == "entry"
    ):
        index += 2
    return index


def section_of(steps: tuple[PathStep, ...]) -> tuple[str, int] | None:
    """Section connue contenant le chemin ``steps`` : sa nature et la longueur de son chemin."""
    start = _scope_length(steps)
    for length in (2, 1):
        tags = tuple(tag for tag, _ in steps[start : start + length])
        if tags in SECTIONS:
            return "/".join(tags), start + len(tags)
    return None


def unique(element: Element) -> bool:
    """Vrai si aucun frère ne porte la même balise et le même nom."""
    parent = element.getparent()
    if parent is None:
        return True
    name = element.get("name")
    return sum(1 for node in parent.findall(str(element.tag)) if node.get("name") == name) == 1


def _is_list(node: Element) -> bool:
    """Vrai si ``node`` ne contient que des membres simples et non vides."""
    return all(
        child.tag == "member" and not child.attrib and not len(child) and child.text
        for child in node
    )


def _leaves(node: Element, path: Path) -> Iterator[tuple[Element, Path, tuple[str, ...], bool]]:
    """Feuilles et listes sous ``node``.

    Raises:
        ValueError: forme non restituable.
    """
    if set(node.attrib) - {"name"}:
        raise ValueError("attribut inattendu")
    children = list(node)
    if not children:
        yield node, path, (node.text,) if node.text else (), False
        return
    if node.text or any(child.tail for child in children):
        raise ValueError("texte mêlé à des balises")
    if _is_list(node):
        yield node, path, tuple(child.text or "" for child in children), True
        return
    steps = [(str(child.tag), child.get("name")) for child in children]
    if len(set(steps)) != len(steps) or any(tag == "member" for tag, _ in steps):
        raise ValueError("éléments répétés")
    for child, step in zip(children, steps, strict=True):
        yield from _leaves(child, (*path, step))


def capture(
    state: ParseState, element: Element, base: Path = (), origin: Origin | None = None
) -> tuple[Setting, ...] | None:
    """Valeurs de ``element``, marqué compris ; ``None`` si la forme n'est pas restituable.

    Args:
        state: état d'analyse.
        element: fragment à lire.
        base: chemin de ``element`` relatif à l'élément porteur des valeurs.
        origin: provenance de l'élément porteur ; une valeur de même provenance ne la répète pas.
    """
    check_deadline()
    if not unique(element):
        return None
    try:
        leaves = list(_leaves(element, base))
    except ValueError:
        return None
    state.walker.consume(element)
    settings: list[Setting] = []
    for node, path, values, is_list in leaves:
        own = state.provenance(node) if state.layered else origin
        settings.append(
            Setting(
                path=path, values=values, is_list=is_list, origin=None if own == origin else own
            )
        )
    return tuple(settings)


def config_path(state: ParseState, element: Element) -> Path:
    """Chemin structuré de ``element`` dans le fichier importé."""
    return path_steps(state.origin(element))
