"""Commandes ``set`` PAN-OS qui font passer une base de règles d'un état à un autre.

Le retour arrière est la même génération, états échangés. Rien n'est envoyé : ce sont des lignes à
relire, puis à saisir en mode configuration.

Défense contre l'injection : un nom vient d'un fichier non fiable et finit dans un terminal. Une
valeur qui ne peut pas être écrite sûrement entre guillemets (caractère de contrôle, guillemet,
« ? » qui ouvre l'aide du terminal, secret masqué) ne l'est pas : la ligne devient une note à
traiter à la main.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import batched
from typing import Final

from fwaudit.model.draft import ANY_NAME, RuleDraft
from fwaudit.model.policy import RuleType, Stage
from fwaudit.model.secrets import MARKER_PREFIX
from fwaudit.vendors.paloalto import NO, PROFILE_GROUP, YES

_BARE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]*$")
#: Membres d'une liste par commande : une ligne de terminal est bornée.
MEMBERS_PER_LINE: Final = 20
#: Champ du brouillon → mot de la commande, pour les listes.
_LISTS: Final = (
    ("source_zones", "from"),
    ("destination_zones", "to"),
    ("sources", "source"),
    ("destinations", "destination"),
    ("users", "source-user"),
    ("applications", "application"),
    ("services", "service"),
    ("url_categories", "category"),
    ("source_hip", "source-hip"),
    ("destination_hip", "destination-hip"),
    ("tags", "tag"),
)
_REQUIRED: Final = frozenset({"from", "to", "source", "destination", "application", "service"})
#: Champ → mot, valeur par défaut, pour les booléens.
_FLAGS: Final = (
    ("negate_source", "negate-source", False),
    ("negate_destination", "negate-destination", False),
    ("log_start", "log-start", False),
    ("log_end", "log-end", True),
)
_TEXTS: Final = (
    ("schedule", "schedule"),
    ("log_profile", "log-setting"),
    ("comment", "description"),
)


class UnwritableError(ValueError):
    """Valeur qui ne peut pas être écrite sûrement dans une commande."""


def writable(value: str) -> bool:
    """Vrai si ``value`` peut être écrite dans une commande, au besoin entre guillemets."""
    return (
        bool(value)
        and value == value.strip()
        and not any(char in '"?' or unicodedata.category(char) in _REFUSED for char in value)
        and not value.endswith("\\")
        and MARKER_PREFIX not in value
    )


#: Contrôles, caractères invisibles ou de sens d'écriture, séparateurs de ligne et de paragraphe.
_REFUSED: Final = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def quote(value: str) -> str:
    """Valeur prête à figurer dans une commande.

    Raises:
        UnwritableError: valeur non représentable.
    """
    if not writable(value):
        raise UnwritableError(value)
    return value if _BARE.match(value) else f'"{value}"'


def readable(text: str) -> str:
    """Texte d'une note : sur une ligne, sans secret ni caractère de contrôle."""
    hidden = re.sub(re.escape(MARKER_PREFIX) + "[0-9a-f]*", "(secret masqué)", text)
    return "".join(char if char.isprintable() else "�" for char in hidden)


@dataclass(frozen=True, slots=True)
class Line:
    """Ligne produite.

    Attributes:
        text: commande, ou note.
        note: la ligne n'est pas une commande.
    """

    text: str
    note: bool = False

    def __str__(self) -> str:
        """Ligne telle qu'écrite dans le fichier : une note est précédée de « # »."""
        return f"# {self.text}" if self.note else self.text


@dataclass(frozen=True, slots=True)
class Scope:
    """Base de règles visée.

    Attributes:
        stage: étape d'évaluation.
        device_group: device group Panorama.
        shared: niveau partagé de Panorama.
        vsys: vsys d'un pare-feu qui en a plusieurs.
    """

    stage: Stage = Stage.MAIN
    device_group: str | None = None
    shared: bool = False
    vsys: str | None = None

    def path(self) -> str:
        """Début des commandes.

        Raises:
            UnwritableError: nom non représentable.
        """
        base = "rulebase" if self.stage is Stage.MAIN else f"{self.stage.value}-rulebase"
        if self.shared:
            place = "shared "
        elif self.device_group is not None:
            place = f"device-group {quote(self.device_group)} "
        else:
            place = f"vsys {quote(self.vsys)} " if self.vsys is not None else ""
        return f"{place}{base} security rules"


@dataclass(frozen=True, slots=True)
class Side:
    """État d'une base de règles.

    Attributes:
        order: clé et nom de chaque règle, dans l'ordre d'évaluation.
        drafts: contenu des règles qui ont changé, par clé.
    """

    order: Sequence[tuple[str, str]]
    drafts: Mapping[str, RuleDraft] = field(default_factory=dict)


def moved(old: Sequence[str], new: Sequence[str]) -> set[str]:
    """Plus petit ensemble de clés à déplacer pour passer d'un ordre à l'autre.

    Les clés présentes d'un seul côté ne comptent pas. Ne bougent pas celles de la plus longue
    suite croissante.
    """
    rank = {key: index for index, key in enumerate(old)}
    common = [key for key in new if key in rank]
    tails: list[int] = []
    chain: list[tuple[int, str, int]] = []  # rang, clé, maillon précédent
    last: list[int] = []
    for key in common:
        place = bisect_left(tails, rank[key])
        link = (rank[key], key, last[place - 1] if place else -1)
        if place == len(tails):
            tails.append(rank[key])
            last.append(len(chain))
        else:
            tails[place] = rank[key]
            last[place] = len(chain)
        chain.append(link)
    kept: set[str] = set()
    current = last[-1] if last else -1
    while current >= 0:
        _, key, previous = chain[current]
        kept.add(key)
        current = previous
    return set(common) - kept


class _Value(str):
    """Nom ou texte venu de la configuration ou d'une saisie, à écrire entre guillemets."""

    __slots__ = ()


@dataclass
class CommandWriter:
    """Génère les commandes d'une base de règles.

    Attributes:
        scope: base visée.
        old: état de départ.
        new: état d'arrivée.
    """

    scope: Scope
    old: Side
    new: Side
    _path: str = ""
    _found: list[Line] = field(default_factory=list)

    def lines(self) -> list[Line]:
        """Suppressions, renommages, modifications, créations, puis déplacements."""
        self._found = []
        try:
            self._path = self.scope.path()
        except UnwritableError:
            return [Line("Base de règles au nom non représentable : à traiter à la main.", True)]
        before, after = dict(self.old.order), dict(self.new.order)
        for key, name in self.old.order:
            if key not in after:
                self._emit(name, "suppression", "delete", self._path, _Value(name))
        for key, name in self.old.order:
            target = after.get(key, name)
            if target != name:
                words = (self._path, _Value(name), "to", _Value(target))
                self._emit(name, "renommage", "rename", *words)
        for key, name in self.new.order:
            draft = self.new.drafts.get(key)
            if draft is not None:
                self._rule(name, self.old.drafts.get(key), draft)
        self._moves({key for key in after if key not in before})
        return self._found

    def _emit(self, rule: str, what: str, *words: str) -> None:
        """Ajoute une commande, ou une note si une valeur n'est pas représentable."""
        try:
            text = " ".join(quote(w) if isinstance(w, _Value) else w for w in words)
        except UnwritableError:
            note = f"Règle « {readable(rule)} », {what} : à traiter à la main."
            self._found.append(Line(note, note=True))
        else:
            self._found.append(Line(text))

    def _moves(self, created: set[str]) -> None:
        """Place chaque règle créée ou déplacée juste après celle qui la précède."""
        pending = moved([k for k, _ in self.old.order], [k for k, _ in self.new.order]) | created
        remaining = len(self.new.order)
        # Les règles créées en fin de base y sont déjà.
        while remaining and self.new.order[remaining - 1][0] in created:
            remaining -= 1
        previous: str | None = None
        for key, name in self.new.order[:remaining]:
            if key in pending:
                where = ("top",) if previous is None else ("after", _Value(previous))
                self._emit(name, "position", "move", self._path, _Value(name), *where)
            previous = name

    # --- Contenu d'une règle ------------------------------------------------------------------

    def _rule(self, name: str, old: RuleDraft | None, new: RuleDraft) -> None:
        """Modifie une règle, ou la crée si ``old`` est absent."""
        if not writable(name):
            self._emit(name, "contenu", _Value(name))
            return
        for attribute, word in _LISTS:
            before = None if old is None else getattr(old, attribute)
            self._list(name, word, before, getattr(new, attribute))
        if old is None or old.action != new.action:
            self._set(name, "action", new.action)
        if old is None or old.enabled != new.enabled:
            self._set(name, "disabled", NO if new.enabled else YES)
        for attribute, word, default in _FLAGS:
            value = getattr(new, attribute)
            if value != (default if old is None else getattr(old, attribute)):
                self._set(name, word, YES if value else NO)
        if new.rule_type is not (RuleType.UNIVERSAL if old is None else old.rule_type):
            self._set(name, "rule-type", new.rule_type.value)
        for attribute, word in _TEXTS:
            before = None if old is None else getattr(old, attribute)
            self._text(name, word, before, getattr(new, attribute))
        self._profiles(name, () if old is None else old.profiles, new.profiles)

    def _set(self, name: str, word: str, *values: str) -> None:
        self._emit(name, word, "set", self._path, _Value(name), word, *values)

    def _delete(self, name: str, word: str, *values: str) -> None:
        self._emit(name, word, "delete", self._path, _Value(name), word, *values)

    def _text(self, name: str, word: str, old: str | None, new: str | None) -> None:
        if old == new:
            return
        if new is None:
            self._delete(name, word)
        else:
            self._set(name, word, _Value(new))

    def _list(
        self, name: str, word: str, old: tuple[str, ...] | None, new: tuple[str, ...]
    ) -> None:
        """Liste : ``set`` ajoute des membres, il faut donc retirer ceux qui partent."""
        default = ANY_NAME if word not in {"tag", "source-hip", "destination-hip"} else ()
        if old is None:
            if new != default or word in _REQUIRED:
                self._members(name, (word,), new)
            return
        gone = [member for member in old if member not in new]
        if gone and len(gone) == len(old):
            self._delete(name, word)
        else:
            for member in gone:
                self._delete(name, word, _Value(member))
        self._members(name, (word,), [member for member in new if member not in old])

    def _members(self, name: str, words: tuple[str, ...], values: Sequence[str]) -> None:
        for batch in batched(values, MEMBERS_PER_LINE, strict=False):
            if len(batch) == 1:
                self._set(name, *words, _Value(batch[0]))
            else:
                self._set(name, *words, "[", *map(_Value, batch), "]")

    def _profiles(self, name: str, old: tuple[str, ...], new: tuple[str, ...]) -> None:
        """Groupe de profils ou profils par type, l'un excluant l'autre : tout est réécrit."""
        if set(old) == set(new):
            return
        if old:
            self._delete(name, "profile-setting")
        by_type: dict[str, list[str]] = {}
        for profile in new:
            kind, _, value = profile.partition("/")
            by_type.setdefault(kind, []).append(value)
        for kind, values in by_type.items():
            # Le type vient d'une balise du fichier : il est traité comme un nom.
            words = (PROFILE_GROUP,) if kind == PROFILE_GROUP else ("profiles", _Value(kind))
            self._members(name, ("profile-setting", *words), values)
