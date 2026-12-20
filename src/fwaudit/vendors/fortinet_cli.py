"""Lecture et écriture de la syntaxe CLI FortiOS (``config … edit … set … next … end``).

Le texte importé est hostile (ADR-0008) : la lecture est itérative (pas de récursion sur
l'entrée), la profondeur est bornée et toute structure mal formée est refusée avec le numéro de
ligne. L'arbre produit garde la trace de ce que le parseur a lu (:meth:`Node.get`,
:meth:`Node.config`, :meth:`Node.entries`) : le reste est conservé tel quel, soit comme réglages
d'un élément du NIR (:meth:`Node.extras`), soit comme bloc non analysé.

L'écriture (:func:`dump`) est canonique : relire un texte écrit redonne le même arbre, ce qui rend
l'aller-retour stable.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import JsonValue

from fwaudit.core.errors import ValidationError

MAX_DEPTH: Final = 32
INDENT: Final = "    "
#: Clé, dans :meth:`Node.extras`, des sous-blocs « config » non lus d'une entrée.
BLOCKS_KEY: Final = "_blocks"
#: Commandes de réglage reconnues (``set`` est de loin la plus fréquente).
SETTING_COMMANDS: Final = frozenset({"set", "unset", "append", "select", "unselect"})
_TOKEN: Final = re.compile(
    r'(?P<quoted>"(?:[^"\\]|\\.)*")|(?P<newline>\n)|(?P<space>[ \t\r]+)|(?P<word>[^\s"]+)'
    r'|(?P<bad>")',
    re.DOTALL,
)
_ESCAPE: Final = re.compile(r"\\(.)", re.DOTALL)
_PLAIN: Final = re.compile(r"^[^\s\"\\#]+$")

NodeKind = Literal["root", "config", "edit"]


@dataclass(frozen=True)
class Token:
    """Mot d'une commande.

    Attributes:
        text: texte, sans guillemets ni échappements.
        quoted: écrit entre guillemets dans le fichier.
    """

    text: str
    quoted: bool = False


@dataclass
class Setting:
    """Réglage (``set clé valeurs…``, ``unset clé``…).

    Attributes:
        command: commande (``set``, ``unset``…).
        key: nom du réglage.
        values: valeurs.
        line: numéro de ligne.
    """

    command: str
    key: str
    values: list[Token]
    line: int = 0

    @property
    def texts(self) -> list[str]:
        """Valeurs, sans guillemets."""
        return [token.text for token in self.values]

    @property
    def slot(self) -> str:
        """Clé de rangement : le nom du réglage, préfixé par la commande si ce n'est pas ``set``."""
        return self.key if self.command == "set" else f"{self.command}:{self.key}"


@dataclass(eq=False)
class Node:
    """Bloc ``config`` ou entrée ``edit`` (ou racine du fichier).

    Attributes:
        kind: nature du bloc.
        tokens: mots qui suivent ``config`` ou ``edit``.
        line_start: ligne d'ouverture.
        line_end: ligne de fermeture (``next`` ou ``end``).
        settings: réglages, dans l'ordre du fichier.
        children: blocs enfants (entrées d'un ``config``, sous-blocs d'une entrée).
        parent: bloc parent.
        consumed: le bloc a été lu par le parseur.
        used: réglages lus par le parseur.
        header: lignes de commentaire du début du fichier (racine seulement).
    """

    kind: NodeKind
    tokens: list[Token] = field(default_factory=list)
    line_start: int = 0
    line_end: int = 0
    settings: dict[str, Setting] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)
    parent: Node | None = None
    consumed: bool = False
    used: set[str] = field(default_factory=set)
    header: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        """Chemin d'un ``config`` (``firewall policy``) ou nom d'une entrée."""
        return " ".join(token.text for token in self.tokens)

    # --- Lecture suivie -----------------------------------------------------------------------

    def get(self, key: str) -> Setting | None:
        """Réglage ``set key``, marqué comme lu."""
        self.used.add(key)
        return self.settings.get(key)

    def values(self, key: str) -> list[str]:
        """Valeurs non vides du réglage ``key`` (liste vide s'il est absent).

        Une valeur vide (``set comments ""``) équivaut pour FortiOS à une valeur absente.
        """
        setting = self.get(key)
        return [text for text in setting.texts if text] if setting is not None else []

    def value(self, key: str, default: str | None = None) -> str | None:
        """Première valeur du réglage ``key``, ou ``default``."""
        texts = self.values(key)
        return texts[0] if texts else default

    def text(self, key: str) -> str | None:
        """Valeurs du réglage ``key`` jointes par une espace, ou ``None``."""
        texts = self.values(key)
        return " ".join(texts) if texts else None

    def config(self, name: str) -> Node | None:
        """Premier sous-bloc ``config name``, marqué comme lu."""
        found = next((c for c in self.children if c.kind == "config" and c.name == name), None)
        if found is not None:
            found.consumed = True
        return found

    def configs(self, name: str) -> list[Node]:
        """Tous les sous-blocs ``config name``, marqués comme lus."""
        found = [c for c in self.children if c.kind == "config" and c.name == name]
        for node in found:
            node.consumed = True
        return found

    def entries(self) -> list[Node]:
        """Entrées ``edit`` du bloc, marquées comme lues.

        Une entrée dont le nom est déjà apparu n'est pas rendue : elle reste non lue, donc
        conservée comme bloc non analysé et signalée.
        """
        found: list[Node] = []
        seen: set[str] = set()
        for node in self.children:
            if node.kind == "edit" and node.name not in seen:
                seen.add(node.name)
                node.consumed = True
                found.append(node)
        return found

    def consume(self) -> None:
        """Marque le bloc et tout son contenu comme lus (bloc conservé ailleurs, en entier)."""
        for node in walk(self):
            node.consumed = True
            node.used.update(node.settings)

    def extras(self) -> dict[str, JsonValue]:
        """Réglages et sous-blocs non lus, désormais conservés par l'élément du NIR.

        Returns:
            ``{réglage: [valeurs…]}``, et sous :data:`BLOCKS_KEY` le texte des sous-blocs.
        """
        result: dict[str, JsonValue] = {
            slot: list(setting.texts)
            for slot, setting in self.settings.items()
            if slot not in self.used
        }
        self.used.update(self.settings)
        blocks: list[JsonValue] = []
        for child in self.children:
            if not child.consumed:
                child.consume()
                blocks.append(dump(child))
        if blocks:
            result[BLOCKS_KEY] = blocks
        return result


def walk(node: Node) -> Iterator[Node]:
    """Parcourt ``node`` et ses descendants (itératif, ordre du document)."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def path_names(node: Node) -> list[str]:
    """Noms des blocs ancêtres de ``node`` (sans la racine), du plus haut au plus proche."""
    names: list[str] = []
    current = node.parent
    while current is not None and current.kind != "root":
        names.append(current.name)
        current = current.parent
    return list(reversed(names))


# --- Lecture ------------------------------------------------------------------------------------


def _statements(text: str) -> Iterator[tuple[int, list[Token]]]:
    """Découpe le texte en commandes (une par ligne hors guillemets), avec leur numéro de ligne.

    Raises:
        ValidationError: guillemet non fermé.
    """
    line = 1
    start = 1
    words: list[Token] = []
    for match in _TOKEN.finditer(text):
        kind = match.lastgroup
        if kind == "newline":
            if words:
                yield start, words
            words = []
            line += 1
        elif kind == "quoted":
            if not words:
                start = line
            raw = match.group()[1:-1]
            words.append(Token(_ESCAPE.sub(r"\1", raw), quoted=True))
            line += raw.count("\n")
        elif kind == "word":
            if not words:
                start = line
            words.append(Token(match.group()))
        elif kind == "bad":
            msg = f"ligne {line} : guillemet non fermé"
            raise ValidationError(msg)
    if words:
        yield start, words


class _Reader:
    """Construction de l'arbre à partir des commandes."""

    def __init__(self) -> None:
        self.root = Node("root")
        self.stack: list[Node] = [self.root]

    @property
    def top(self) -> Node:
        return self.stack[-1]

    def feed(self, line: int, words: list[Token]) -> None:
        """Traite une commande.

        Raises:
            ValidationError: commande inconnue ou mal placée.
        """
        command, args = words[0].text, words[1:]
        if command.startswith("#"):
            self._comment(line, words)
        elif command == "config":
            self._open("config", line, args)
        elif command == "edit":
            self._open("edit", line, args)
        elif command in {"next", "end"}:
            self._close(command, line)
        elif command in SETTING_COMMANDS:
            self._setting(command, line, args)
        else:
            msg = f"ligne {line} : commande inconnue « {command[:40]} »"
            raise ValidationError(msg)

    def _comment(self, line: int, words: list[Token]) -> None:
        if self.top is not self.root or self.root.children:
            return  # commentaire hors en-tête : sans effet sur la configuration
        self.root.header.append(" ".join(token.text for token in words))
        self.root.line_end = line

    def _open(self, kind: NodeKind, line: int, args: list[Token]) -> None:
        parent = self.top
        if not args or (kind == "edit" and parent.kind != "config"):
            msg = f"ligne {line} : « {kind} » mal placé ou sans nom"
            raise ValidationError(msg)
        if len(self.stack) > MAX_DEPTH:
            msg = f"ligne {line} : imbrication supérieure à {MAX_DEPTH} niveaux"
            raise ValidationError(msg)
        node = Node(kind, list(args), line_start=line, parent=parent)
        parent.children.append(node)
        self.stack.append(node)

    def _close(self, command: str, line: int) -> None:
        expected = "edit" if command == "next" else "config"
        if self.top.kind != expected:
            msg = f"ligne {line} : « {command} » sans bloc « {expected} » ouvert"
            raise ValidationError(msg)
        self.top.line_end = line
        self.stack.pop()

    def _setting(self, command: str, line: int, args: list[Token]) -> None:
        if self.top.kind == "root" or not args:
            msg = f"ligne {line} : réglage « {command} » hors bloc ou sans nom"
            raise ValidationError(msg)
        setting = Setting(command, args[0].text, list(args[1:]), line)
        if command == "append":
            existing = self.top.settings.get(setting.key)
            if existing is not None and existing.command == "set":
                existing.values.extend(setting.values)
                return
        self.top.settings[setting.slot] = setting


def parse(text: str) -> Node:
    """Lit un texte CLI FortiOS.

    Returns:
        La racine de l'arbre.

    Raises:
        ValidationError: structure mal formée (bloc non fermé, commande inconnue…).
    """
    reader = _Reader()
    for line, words in _statements(text):
        reader.feed(line, words)
    if len(reader.stack) != 1:
        msg = f"bloc « {reader.top.name[:60]} » ouvert ligne {reader.top.line_start} non fermé"
        raise ValidationError(msg)
    return reader.root


def parse_fragment(text: str) -> list[Node]:
    """Lit un fragment conservé : blocs ``config`` ou entrées ``edit`` isolées.

    Une entrée isolée (bloc libéré par le parseur) est lue dans un bloc ``config`` provisoire,
    puis détachée de celui-ci.

    Returns:
        Les blocs du fragment, sans parent.

    Raises:
        ValidationError: fragment mal formé.
    """
    first = next(iter(_statements(text)), None)
    if first is None or first[1][0].text != "edit":
        nodes = parse(text).children
    else:
        nodes = parse(f"config _fragment\n{text}\nend\n").children[0].children
    for node in nodes:
        node.parent = None
    return nodes


# --- Écriture -----------------------------------------------------------------------------------


def quote(text: str) -> str:
    """Valeur entre guillemets, avec échappement des guillemets et barres obliques inverses."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_token(token: Token) -> str:
    """Mot tel qu'écrit : entre guillemets s'il l'était, ou si sa forme l'impose."""
    if token.quoted or _PLAIN.match(token.text) is None:
        return quote(token.text)
    return token.text


def dump(node: Node, depth: int = 0) -> str:
    """Texte canonique d'un bloc (la racine donne le fichier complet).

    Args:
        node: bloc à écrire.
        depth: niveau d'indentation de départ.
    """
    lines: list[str] = []
    if node.kind == "root":
        lines.extend(node.header)
        lines.extend(dump(child, depth) for child in node.children)
        return "\n".join(lines) + "\n"
    pad = INDENT * depth
    words = " ".join(render_token(token) for token in node.tokens)
    lines.append(f"{pad}{node.kind} {words}")
    for setting in node.settings.values():
        values = "".join(" " + render_token(token) for token in setting.values)
        lines.append(f"{pad}{INDENT}{setting.command} {setting.key}{values}")
    lines.extend(dump(child, depth + 1) for child in node.children)
    lines.append(f"{pad}{'next' if node.kind == 'edit' else 'end'}")
    return "\n".join(lines)


# --- Construction (renderer) --------------------------------------------------------------------


def tokens(values: list[str] | tuple[str, ...], quoted: bool = False) -> list[Token]:
    """Mots à partir de textes (``quoted`` : toujours entre guillemets, comme les noms FortiOS)."""
    return [Token(value, quoted=quoted) for value in values]


def new_config(parent: Node, name: str) -> Node:
    """Ajoute (ou retrouve) le sous-bloc ``config name`` de ``parent``."""
    found = next((c for c in parent.children if c.kind == "config" and c.name == name), None)
    if found is not None:
        return found
    node = Node("config", tokens(name.split()), parent=parent)
    parent.children.append(node)
    return node


def new_entry(parent: Node, name: str) -> Node:
    """Ajoute l'entrée ``edit "name"`` à un bloc ``config``."""
    node = Node("edit", [Token(name, quoted=not name.isdigit())], parent=parent)
    parent.children.append(node)
    return node


def put(node: Node, key: str, values: list[str] | tuple[str, ...], quoted: bool = False) -> None:
    """Écrit ``set key valeurs…`` dans ``node`` (sans effet si ``values`` est vide)."""
    if values:
        node.settings[key] = Setting("set", key, tokens(values, quoted))


def restore(node: Node, extras: object) -> None:
    """Réécrit dans ``node`` les réglages et sous-blocs conservés par :meth:`Node.extras`."""
    if not isinstance(extras, dict):
        return
    for slot, values in extras.items():
        if slot == BLOCKS_KEY:
            continue
        command, _, key = slot.rpartition(":") if ":" in slot else ("set", "", slot)
        texts = [str(value) for value in values] if isinstance(values, list) else []
        node.settings.setdefault(slot, Setting(command or "set", key, tokens(texts)))
    blocks = extras.get(BLOCKS_KEY)
    for text in blocks if isinstance(blocks, list) else []:
        for child in parse_fragment(str(text)):
            child.parent = node
            node.children.append(child)
