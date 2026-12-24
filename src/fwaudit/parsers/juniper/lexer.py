"""Lecture des trois écritures d'une configuration Junos en une suite d'instructions (ADR-0019).

* ``show configuration | display set`` : une instruction par ligne ;
* ``show configuration`` : blocs entre accolades ;
* ``show configuration | display xml`` : document XML, lu par :mod:`fwaudit.core.xml`.

Une **instruction** est le chemin complet d'une valeur, mot à mot. Une liste entre crochets donne
une instruction par valeur. Les secrets sont remplacés par un marqueur dès la lecture.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.model.secrets import MARKER_PREFIX
from fwaudit.parsers.juniper.masking import Masker
from fwaudit.vendors.juniper import command, unquote

FORMAT_SET: Final = "set"
FORMAT_TEXT: Final = "text"
FORMAT_XML: Final = "xml"
MAX_DEPTH: Final = 64
#: Nombre d'instructions qu'une seule ligne peut produire (listes entre crochets).
MAX_EXPANSION: Final = 10_000
_PROMPT: Final = re.compile(
    r"^(?:\{[\w:-]+\}(?:\[edit\])?|\S{1,80}@\S{1,80}[>#].*|---\(more.*)\s*$"
)
_VERBS: Final = frozenset({"set", "deactivate"})
#: Commandes de modification : le fichier est un script, pas un export.
_EDITS: Final = frozenset(
    {"activate", "delete", "rename", "insert", "copy", "edit", "replace", "wildcard", "top", "up"}
)
_TOKEN: Final = re.compile(
    r"""(?P<comment>/\*.*?(?:\*/|\Z)|\#[^\n]*)
    |(?P<string>"(?:[^"\\]|\\.)*(?:"|\Z))
    |(?P<mark>[{};\[\]])
    |(?P<newline>\n)
    |(?P<blank>[ \t\r\f\v]+)
    |(?P<word>(?:[^\s{};\[\]"#/]|/(?!\*)|(?<=\S)\#)+)""",
    re.DOTALL | re.VERBOSE,
)
_FLAGS: Final = frozenset({"inactive:", "protect:", "replace:", "active:"})


@dataclass
class Statement:
    """Instruction de configuration.

    Attributes:
        words: chemin complet, secrets masqués.
        rank: rang dans le fichier.
        line: numéro de ligne.
        verb: ``set`` ou ``deactivate``.
        used: instruction prise en charge par un lecteur.
        group: groupe dont l'instruction est héritée, ``None`` si elle est écrite sur place.
    """

    words: tuple[str, ...]
    rank: int
    line: int
    verb: str = "set"
    used: bool = False
    group: str | None = None

    @property
    def text(self) -> str:
        """Instruction telle que l'écrit ``display set``."""
        return command(self.words, self.verb)


@dataclass
class Reading:
    """Résultat de la lecture d'un fichier.

    Attributes:
        form: écriture reconnue.
        statements: instructions, dans l'ordre du fichier.
        masked: nombre de secrets masqués.
        edits: commandes de modification rencontrées (nature de la commande).
        comments: nombre d'annotations ``/* … */`` ignorées.
        broken: lignes illisibles.
    """

    form: str
    statements: list[Statement] = field(default_factory=list)
    masked: int = 0
    edits: list[str] = field(default_factory=list)
    comments: int = 0
    broken: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    line: int


class _Collector:
    """Ajoute des instructions masquées et numérotées à un résultat."""

    def __init__(self, form: str, key: bytes) -> None:
        self.reading = Reading(form)
        self._masker = Masker(key)

    def add(self, words: list[str], line: int, verb: str = "set") -> None:
        """Enregistre une instruction."""
        if not words:
            return
        if len(words) > MAX_DEPTH * 4:
            msg = f"configuration Junos refusée : instruction trop longue (ligne {line})"
            raise ValidationError(msg)
        masked = self._masker.mask(words)
        self.reading.masked = self._masker.count
        rank = len(self.reading.statements)
        self.reading.statements.append(Statement(tuple(masked), rank, line, verb))

    def finish(self) -> Reading:
        """Lecture terminée : désactivations après les définitions, puis numérotation."""
        ordered = sorted(self.reading.statements, key=lambda s: s.verb == "deactivate")
        for rank, statement in enumerate(ordered):
            statement.rank = rank
        self.reading.statements = ordered
        return self.reading

    def secret_data(self) -> None:
        """Annotation « SECRET-DATA » : la dernière valeur lue est un secret."""
        last = self.reading.statements[-1] if self.reading.statements else None
        if last is not None and not any(MARKER_PREFIX in word for word in last.words):
            last.words = (*last.words[:-1], self._masker.hide(last.words[-1]))
            self.reading.masked = self._masker.count


def read(text: str, key: bytes) -> Reading:
    """Lit une configuration texte, en reconnaissant son écriture."""
    set_form = re.search(r"^\s*(?:set|deactivate)\s+\S", text, re.MULTILINE) is not None
    return read_set(text, key) if set_form else read_text(text, key)


# --- Analyse lexicale --------------------------------------------------------------------------


def _tokens(text: str, first_line: int = 1) -> Iterator[_Token]:
    line = first_line
    for match in _TOKEN.finditer(text):
        kind = match.lastgroup or "blank"
        value = match.group()
        if kind == "string":
            yield _Token("word", unquote(value), line)
        elif kind != "blank":
            yield _Token(kind, value, line)
        line += value.count("\n")


def _expand(items: list[str | list[str]], line: int) -> list[list[str]]:
    """Développe les listes entre crochets : une instruction par valeur."""
    found: list[list[str]] = [[]]
    for item in items:
        choices = item if isinstance(item, list) else [item]
        if len(found) * len(choices) > MAX_EXPANSION:
            msg = f"configuration Junos refusée : liste trop longue (ligne {line})"
            raise ValidationError(msg)
        found = [[*words, choice] for words in found for choice in choices]
    return found


# --- « display set » ---------------------------------------------------------------------------


def read_set(text: str, key: bytes) -> Reading:
    """Lit une suite de commandes ``set`` et ``deactivate``."""
    collector = _Collector(FORMAT_SET, key)
    reading = collector.reading
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or _PROMPT.match(line):
            continue
        verb = line.split(None, 1)[0]
        if verb in _EDITS:
            reading.edits.append(verb)
            continue
        items = _line_items(line, number) if verb in _VERBS else None
        if items is None:
            reading.broken.append(number)
            continue
        for words in _expand(items[1:], number):
            collector.add(words, number, verb)
    return collector.finish()


def _line_items(line: str, number: int) -> list[str | list[str]] | None:
    """Mots et listes d'une ligne ; ``None`` si elle est mal formée."""
    items: list[str | list[str]] = []
    group: list[str] | None = None
    for token in _tokens(line, number):
        if token.kind == "comment":
            break
        if token.text == "[" and token.kind == "mark" and group is None:
            group = []
        elif token.text == "]" and token.kind == "mark" and group is not None:
            items.append(group)
            group = None
        elif token.kind != "word":
            return None
        elif group is not None:
            group.append(token.text)
        else:
            items.append(token.text)
    return items if group is None else None


# --- Accolades ---------------------------------------------------------------------------------


@dataclass
class _Braces:
    """Lecture d'un texte à accolades : pile des chemins ouverts et mots en attente."""

    collector: _Collector
    path: list[str] = field(default_factory=list)
    lengths: list[int] = field(default_factory=list)
    items: list[str | list[str]] = field(default_factory=list)
    group: list[str] | None = None
    inactive: bool = False
    line: int = 0

    def feed(self, token: _Token) -> None:
        """Traite un élément du texte."""
        if token.kind == "word":
            self._word(token)
        elif token.text == "[":
            self._unexpected(self.group is not None, token)
            self.group = []
        elif token.text == "]":
            self._unexpected(self.group is None, token)
            self.items.append(self.group or [])
            self.group = None
        elif token.text == "{":
            self._open(token)
        elif token.text == ";":
            self._end(token)
        else:
            self._close(token)

    @staticmethod
    def _unexpected(problem: bool, token: _Token) -> None:
        if problem:
            msg = f"configuration Junos mal formée : « {token.text} » inattendu ligne {token.line}"
            raise ValidationError(msg)

    def _word(self, token: _Token) -> None:
        if self.group is not None:
            self.group.append(token.text)
        elif not self.items and token.text in _FLAGS:
            self.inactive = self.inactive or token.text == "inactive:"
        else:
            self.line = self.line if self.items else token.line
            self.items.append(token.text)

    def _open(self, token: _Token) -> None:
        self._unexpected(
            self.group is not None or not self.items or len(self.lengths) >= MAX_DEPTH, token
        )
        words = [item for item in self.items if isinstance(item, str)]
        self._unexpected(len(words) != len(self.items), token)
        self.path.extend(words)
        self.lengths.append(len(words))
        self._deactivate(self.path)
        self.items = []

    def _end(self, token: _Token) -> None:
        self._unexpected(self.group is not None, token)
        for words in _expand(self.items, self.line) if self.items else []:
            full = [*self.path, *words]
            self.collector.add(full, self.line)
            if self.inactive:
                self.collector.add(full, self.line, "deactivate")
        self.inactive = False
        self.items = []

    def _close(self, token: _Token) -> None:
        self._unexpected(bool(self.items) or self.group is not None or not self.lengths, token)
        length = self.lengths.pop()
        statements = self.collector.reading.statements
        # Un bloc vide est une instruction à part entière (« then { permit { } } »).
        path = tuple(self.path)
        last = statements[-1] if statements else None
        if (
            last is None
            or last.words[: len(path)] != path
            or (last.verb, last.words)
            == (
                "deactivate",
                path,
            )
        ):
            self.collector.add(self.path, token.line)
        del self.path[len(self.path) - length :]

    def _deactivate(self, path: list[str]) -> None:
        if self.inactive:
            self.collector.add(path, self.line, "deactivate")
        self.inactive = False


def read_text(text: str, key: bytes) -> Reading:
    """Lit une configuration à accolades.

    Raises:
        ValidationError: accolades ou crochets mal appariés.
    """
    lines = ["" if _PROMPT.match(line.strip()) else line for line in text.split("\n")]
    collector = _Collector(FORMAT_TEXT, key)
    braces = _Braces(collector)
    for token in _tokens("\n".join(lines)):
        if token.kind == "comment":
            collector.reading.comments += token.text.startswith("/*")
            if "SECRET-DATA" in token.text:
                collector.secret_data()
        elif token.kind != "newline":
            braces.feed(token)
    if braces.lengths or braces.items:
        msg = "configuration Junos tronquée : accolade non refermée"
        raise ValidationError(msg)
    return collector.finish()


# --- XML ---------------------------------------------------------------------------------------

# Balises dont le nom n'apparaît pas dans une commande : seule leur valeur y figure. Relevées dans
# les modèles YANG publiés par Juniper (« cli-feature nokeyword »).
_VALUE_ONLY: Final = frozenset(
    {
        "name",
        "default-action",
        "ip-prefix",
        "addr-prefix",
        "addr-prefix-name",
        "dst-addr",
        "dst-addr-name",
        "ipaddr",
        "pool-name",
        "pool-address-name",
        "low",
        "high",
        "range-high",
        "ri-name",
        "metric-value",
        "filename",
        "start-time-value",
        "rule-set-name",
    }
)
_RENAMED: Final = {
    "from-zone-name": "from-zone",
    "to-zone-name": "to-zone",
    "src-nat-rule-match": "match",
    "dest-nat-rule-match": "match",
    "static-nat-rule-match": "match",
}
_IGNORED: Final = frozenset({"comment", "undocumented"})


def read_xml(data: bytes, key: bytes) -> Reading:
    """Lit la sortie de ``display xml``.

    Raises:
        ValidationError: document mal formé, ou sans élément ``configuration``.
    """
    root = xml.parse_bytes(data)
    configuration = next((e for e in root.iter() if _tag(e) == "configuration"), None)
    if configuration is None:
        msg = "document XML sans élément « configuration »"
        raise ValidationError(msg)
    collector = _Collector(FORMAT_XML, key)
    for child in configuration:
        _walk(child, [], collector)
    return collector.finish()


def _tag(element: xml.Element) -> str:
    return str(element.tag).rpartition("}")[2]


def _walk(element: xml.Element, path: list[str], collector: _Collector) -> None:
    """Instructions d'un élément et de ses descendants."""
    tag = _tag(element)
    if tag in _IGNORED:
        return
    line = xml.source_line(element) or 0
    children = [child for child in element if _tag(child) not in _IGNORED]
    keys = _keys(children)
    here = [*path, *_heading(tag, path, keys), *(word for key in keys for word in _leaf(key))]
    inactive = element.get("inactive") == "inactive"
    if inactive:
        collector.add(here, line, "deactivate")
    rest = [child for child in children if child not in keys]
    for child in rest:
        _walk(child, here, collector)
    if not rest:
        text = (element.text or "").strip() if not children else ""
        collector.add([*here, *([text] if text else [])], line)


def _keys(children: list[xml.Element]) -> list[xml.Element]:
    """Clés d'une liste, à écrire sur le chemin de tout ce qu'elle contient."""
    tags = [_tag(child) for child in children]
    if "from-zone-name" in tags:
        return [c for c in children if _tag(c) in {"from-zone-name", "to-zone-name"}]
    return [c for c, tag in zip(children, tags, strict=True) if tag == "name"][:1]


def _heading(tag: str, path: list[str], keys: list[xml.Element]) -> list[str]:
    """Mots ajoutés au chemin par une balise."""
    pair = any(_tag(key) == "from-zone-name" for key in keys)
    listed = tag == "interface" and path[-1:] == ["interfaces"]
    if pair or listed or tag == "contents" or tag in _VALUE_ONLY:
        return []
    return [_RENAMED.get(tag, tag)]


def _leaf(element: xml.Element) -> list[str]:
    tag = _tag(element)
    text = (element.text or "").strip()
    return [*([_RENAMED[tag]] if tag in _RENAMED else []), text]
