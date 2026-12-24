"""Arbre des instructions Junos et héritage des groupes de configuration (ADR-0019).

Chaque nœud est un mot du chemin. Une instruction désactivée reste dans l'arbre, marquée : elle
est ignorée à la lecture, et conservée dans le rendu.

``apply-groups`` fait hériter une partie de l'arbre du contenu d'un groupe. Ce qui est écrit sur
place passe toujours avant ce qui est hérité, et le groupe appliqué au niveau le plus profond
avant celui d'un niveau supérieur : comme un lecteur retient la première valeur, l'ordre des
enfants suffit à rendre cette priorité.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Final

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError
from fwaudit.parsers.juniper.lexer import Statement
from fwaudit.vendors.juniper import EXT_INHERITED, EXT_SOURCE

APPLY: Final = "apply-groups"
EXCEPT: Final = "apply-groups-except"
GROUPS: Final = "groups"
#: Groupe propre à un membre de grappe : la configuration de node0 est retenue.
NODE_VARIABLE: Final = "${node}"
FIRST_NODE: Final = "node0"
#: Nombre d'instructions héritées au-delà duquel le fichier est refusé.
MAX_INHERITED: Final = 500_000


@dataclass
class Node:
    """Mot d'un chemin de configuration.

    Attributes:
        word: mot.
        children: suites possibles, dans l'ordre du fichier.
        statements: instructions qui s'arrêtent ici (``deactivate`` compris).
        inactive: le nœud est désactivé.
    """

    word: str = ""
    children: dict[str, Node] = field(default_factory=dict)
    statements: list[Statement] = field(default_factory=list)
    inactive: bool = False

    def child(self, word: str) -> Node:
        """Enfant ``word``, créé s'il n'existe pas."""
        if word not in self.children:
            self.children[word] = Node(word)
        return self.children[word]

    def find(self, *path: str) -> Node | None:
        """Nœud au bout de ``path``, désactivé ou non."""
        node: Node | None = self
        for word in path:
            node = node.children.get(word) if node else None
        return node

    def get(self, *path: str) -> Node:
        """Nœud actif au bout de ``path`` ; un nœud vide s'il est absent ou désactivé."""
        node = self
        for word in path:
            following = node.children.get(word)
            if following is None or following.inactive:
                return Node(word)
            node = following
        return node

    def has(self, *path: str) -> bool:
        """Vrai si l'instruction ``path`` est présente et active."""
        found = self.get(*path)
        return bool(found.children or found.statements)

    def active(self) -> list[Node]:
        """Enfants actifs."""
        return [child for child in self.children.values() if not child.inactive]

    def values(self, *path: str) -> list[str]:
        """Valeurs actives qui suivent ``path``."""
        return [child.word for child in self.get(*path).active()]

    def value(self, *path: str) -> str | None:
        """Première valeur qui suit ``path`` (celle qui l'emporte)."""
        return next(iter(self.values(*path)), None)

    def walk(self) -> Iterator[Node]:
        """Le nœud et ses descendants."""
        pending = [self]
        while pending:
            node = pending.pop()
            yield node
            pending.extend(reversed(node.children.values()))

    def paths(self) -> list[list[str]]:
        """Suites de mots actives sous le nœud, une par instruction."""
        found: list[list[str]] = []
        pending: list[tuple[Node, list[str]]] = [(self, [])]
        while pending:
            node, words = pending.pop()
            if any(s.verb == "set" for s in node.statements):
                found.append(words)
            pending.extend((child, [*words, child.word]) for child in reversed(node.active()))
        return found

    def options(self, keywords: Iterable[str]) -> dict[str, list[str]]:
        """Valeurs de chaque mot-clé, qu'ils soient sur une ou plusieurs lignes.

        ``term t1 protocol tcp destination-port 80`` et les deux instructions équivalentes donnent
        le même résultat. La première valeur lue l'emporte.
        """
        known = frozenset(keywords)
        found: dict[str, list[str]] = {}
        for words in self.paths():
            current: str | None = None
            fresh: dict[str, list[str]] = {}
            for word in words:
                if word in known and (current is None or fresh[current]):
                    current = word
                    fresh.setdefault(word, [])
                elif current is not None:
                    fresh[current].append(word)
                else:
                    fresh.setdefault("", []).append(word)
            for key, values in fresh.items():
                if key not in found:
                    found[key] = values
                elif values and values[0] == "to":  # « port 80 » puis « port to 90 »
                    found[key].extend(values)
        return found


def build(statements: Iterable[Statement]) -> Node:
    """Arbre des instructions d'un fichier."""
    root = Node()
    for statement in statements:
        node = root
        for word in statement.words:
            node = node.child(word)
        node.statements.append(statement)
        if statement.verb == "deactivate":
            node.inactive = True
    return root


# --- Lignes d'origine --------------------------------------------------------------------------


def own_statements(nodes: Iterable[Node], skip: Sequence[Node] = ()) -> list[Statement]:
    """Instructions sous ``nodes``, sauf sous ``skip``, dans l'ordre du fichier."""
    excluded = {id(s) for node in skip for inner in node.walk() for s in inner.statements}
    found = {
        id(s): s
        for node in nodes
        for inner in node.walk()
        for s in inner.statements
        if id(s) not in excluded
    }
    return sorted(found.values(), key=lambda s: (s.group is not None, s.rank))


def take(statements: Iterable[Statement]) -> dict[str, JsonValue]:
    """Marque des instructions comme lues et rend l'extension qui les conserve."""
    lines: list[JsonValue] = []
    groups: dict[str, None] = {}
    for statement in statements:
        statement.used = True
        if statement.group is None:
            lines.append([statement.rank, statement.text])
        else:
            groups[statement.group] = None
    found: dict[str, JsonValue] = {EXT_SOURCE: lines}
    if groups:
        found[EXT_INHERITED] = list(groups)
    return found


# --- Groupes de configuration ------------------------------------------------------------------


@dataclass
class Inheritance:
    """Bilan de l'application des groupes.

    Attributes:
        applied: groupes appliqués.
        missing: groupes appliqués mais non définis.
        nested: groupes qui en appliquent d'autres (non suivis).
        per_node: un groupe dépend du membre de la grappe.
        count: nombre d'instructions héritées.
    """

    applied: dict[str, None] = field(default_factory=dict)
    missing: dict[str, None] = field(default_factory=dict)
    nested: dict[str, None] = field(default_factory=dict)
    per_node: bool = False
    count: int = 0


def inherit(root: Node) -> Inheritance:
    """Ajoute à l'arbre ce qu'il hérite de ses groupes."""
    result = Inheritance()
    groups = root.get(GROUPS)
    for path, node in _appliers(root):
        for name in node.values(APPLY):
            actual = FIRST_NODE if name == NODE_VARIABLE else name
            result.per_node = result.per_node or name == NODE_VARIABLE
            source = groups.get(actual)
            if not source.children:
                result.missing[actual] = None
                continue
            result.applied[actual] = None
            if any(True for _ in _appliers(source)):
                result.nested[actual] = None
            for origin in _follow(source, path):
                _merge(node, origin, actual, result)
    return result


def _appliers(root: Node) -> Iterator[tuple[list[str], Node]]:
    """Nœuds portant ``apply-groups``, les plus profonds d'abord."""
    found: list[tuple[list[str], Node]] = []
    pending: list[tuple[list[str], Node]] = [([], root)]
    while pending:
        path, node = pending.pop()
        if node.values(APPLY):
            found.append((path, node))
        pending.extend(
            ([*path, child.word], child)
            for child in reversed(node.active())
            if child.word != GROUPS or path
        )
    yield from sorted(found, key=lambda item: -len(item[0]))


def _wild(word: str) -> str | None:
    """Motif d'un nom générique ``<*>`` ; ``None`` pour un nom ordinaire."""
    return word[1:-1] if word.startswith("<") and word.endswith(">") else None


def _follow(source: Node, path: list[str]) -> list[Node]:
    """Nœuds du groupe qui correspondent à ``path``, noms génériques compris."""
    nodes = [source]
    for word in path:
        nodes = [
            child
            for node in nodes
            for child in node.active()
            if child.word == word
            or ((pattern := _wild(child.word)) is not None and fnmatchcase(word, pattern))
        ]
    return nodes


def _merge(target: Node, source: Node, group: str, result: Inheritance) -> None:
    """Fait hériter ``target`` du contenu de ``source``, sans rien remplacer."""
    pending = [(target, source)]
    while pending:
        into, origin = pending.pop()
        if group in into.values(EXCEPT):
            continue
        for statement in origin.statements:
            if statement.verb == "set" and not into.statements:
                result.count += 1
                if result.count > MAX_INHERITED:
                    msg = "configuration Junos refusée : héritage de groupes trop volumineux"
                    raise ValidationError(msg)
                into.statements.append(
                    Statement((), statement.rank, statement.line, used=True, group=group)
                )
        following: list[tuple[Node, Node]] = []
        for child in origin.active():
            if child.word in {APPLY, EXCEPT}:
                continue
            pattern = _wild(child.word)
            if pattern is None:
                following.append((into.child(child.word), child))
            else:
                following.extend(
                    (existing, child)
                    for existing in into.children.values()
                    if fnmatchcase(existing.word, pattern)
                    and existing.word not in {APPLY, EXCEPT, GROUPS}
                )
        pending.extend(reversed(following))
