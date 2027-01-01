"""Commandes PAN-OS : elles mènent d'un état à l'autre, dans les deux sens, sans injection."""

from __future__ import annotations

import random
import shlex
from typing import Any

import pytest

from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import RuleType, Stage
from fwaudit.model.secrets import MARKER_PREFIX
from fwaudit.renderers.paloalto.commands import (
    CommandWriter,
    Scope,
    Side,
    UnwritableError,
    moved,
    quote,
    readable,
    writable,
)

LISTS = {
    "from": "source_zones",
    "to": "destination_zones",
    "source": "sources",
    "destination": "destinations",
    "source-user": "users",
    "application": "applications",
    "service": "services",
    "category": "url_categories",
    "source-hip": "source_hip",
    "destination-hip": "destination_hip",
    "tag": "tags",
}
VALUES = {
    "action": "action",
    "disabled": "enabled",
    "negate-source": "negate_source",
    "negate-destination": "negate_destination",
    "log-start": "log_start",
    "log-end": "log_end",
    "rule-type": "rule_type",
    "schedule": "schedule",
    "log-setting": "log_profile",
    "description": "comment",
}
DEFAULTS: dict[str, Any] = {
    "disabled": "no",
    "negate-source": "no",
    "negate-destination": "no",
    "log-start": "no",
    "log-end": "yes",
    "rule-type": "universal",
    "schedule": None,
    "log-setting": None,
    "description": None,
    "action": None,
}


def encode(draft: RuleDraft) -> dict[str, Any]:
    """Règle telle que l'équipement la garde, valeurs par défaut comprises."""
    found: dict[str, Any] = {}
    for word, field in LISTS.items():
        found[word] = frozenset(getattr(draft, field)) - {"any"}
    for word, field in VALUES.items():
        value = getattr(draft, field)
        if isinstance(value, bool):
            value = "yes" if value != (field == "enabled") else "no"
        found[word] = str(value) if value is not None else None
    found["profiles"] = frozenset(draft.profiles)
    return found


class Device:
    """Base de règles d'un équipement simulé, modifiée par des commandes."""

    def __init__(self, side: Side) -> None:
        self.rules = {name: encode(side.drafts.get(key, _blank(name))) for key, name in side.order}

    def run(self, lines: list[str], path: str) -> None:
        for line in lines:
            verb, _, rest = line.partition(" ")
            assert rest.startswith(f"{path} "), line
            words = shlex.split(rest.removeprefix(f"{path} "))
            getattr(self, f"_{verb}")(*words)

    def _delete(self, name: str, *words: str) -> None:
        if not words:
            del self.rules[name]
            return
        rule, word = self.rules[name], words[0]
        if word == "profile-setting":
            rule["profiles"] = frozenset()
        elif word in LISTS:
            assert set(words[1:]) <= (rule[word] or {"any"}), words
            rule[word] = rule[word] - set(words[1:]) if words[1:] else frozenset()
        else:
            rule[word] = DEFAULTS[word]

    def _rename(self, name: str, to: str, new: str) -> None:
        assert to == "to" and new not in self.rules
        self.rules = {new if k == name else k: v for k, v in self.rules.items()}

    def _set(self, name: str, word: str, *values: str) -> None:
        empty = {**dict.fromkeys(LISTS, frozenset()), **DEFAULTS, "profiles": frozenset()}
        rule = self.rules.setdefault(name, empty)
        members = {v for v in values if v not in {"[", "]"}}
        if word == "profile-setting":
            kind, *found = values if values[0] == "group" else values[1:]
            rule["profiles"] |= {f"{kind}/{v}" for v in found if v not in {"[", "]"}}
        elif word in LISTS:
            rule[word] |= members - {"any"}
        else:
            (rule[word],) = values

    def _move(self, name: str, where: str, target: str | None = None) -> None:
        rule = self.rules.pop(name)
        items = list(self.rules.items())
        index = 0 if where == "top" else [k for k, _ in items].index(str(target)) + 1
        self.rules = dict([*items[:index], (name, rule), *items[index:]])


def _blank(name: str) -> RuleDraft:
    return RuleDraft(name=name, action="deny")


def check(old: Side, new: Side, scope: Scope | None = None) -> list[str]:
    """Applique les commandes et vérifie l'état obtenu, contenu et ordre."""
    scope = scope or Scope()
    device = Device(old)
    lines = CommandWriter(scope, old, new).lines()
    assert not any(line.note for line in lines)
    commands = [str(line) for line in lines]
    device.run(commands, scope.path())
    assert list(device.rules) == [name for _, name in new.order]
    for key, name in new.order:
        if key in new.drafts:
            assert device.rules[name] == encode(new.drafts[key])
    return commands


def side(*rules: RuleDraft) -> Side:
    """État où la clé d'une règle est son nom."""
    return Side([(r.name, r.name) for r in rules], {r.name: r for r in rules})


WEB = RuleDraft(
    name="web",
    action="allow",
    source_zones=("interne",),
    destination_zones=("externe",),
    sources=("net-a", "net-b"),
    applications=("ssl", "web-browsing"),
    services=("application-default",),
    profiles=("group/standard",),
    comment="Accès web",
)


def test_modification_and_rollback() -> None:
    other = WEB.model_copy(
        update={
            "sources": ("net-b", "192.0.2.7"),
            "negate_source": True,
            "destinations": ("srv web",),
            "users": ("exemple\\alice",),
            "applications": ("any",),
            "action": "reset-both",
            "enabled": False,
            "log_start": True,
            "log_end": False,
            "log_profile": "vers-siem",
            "schedule": "heures ouvrées",
            "rule_type": RuleType.INTERZONE,
            "profiles": ("virus/strict", "spyware/default"),
            "tags": ("à revoir",),
            "comment": None,
        }
    )
    commands = check(side(WEB), side(other.model_copy(update={"users": ("alice",)})))
    path = "rulebase security rules web"
    assert f"delete {path} source net-a" in commands
    assert f"set {path} source 192.0.2.7" in commands
    assert f'set {path} destination "srv web"' in commands
    assert f"delete {path} description" in commands
    assert f"set {path} disabled yes" in commands
    assert not any("net-b" in c for c in commands)
    check(side(other.model_copy(update={"users": ("alice",)})), side(WEB))
    # Un utilisateur de domaine garde sa barre oblique inverse.
    lines = CommandWriter(Scope(), side(WEB), side(other)).lines()
    assert f'set {path} source-user "exemple\\alice"' in [str(line) for line in lines]


def test_creation_deletion_rename_and_order() -> None:
    first, second, third = (_blank(n) for n in ("un", "deux", "trois"))
    old = side(first, second, third)
    new = Side(
        [("neuf", "neuf"), ("trois", "trois"), ("un", "un bis")],
        {"neuf": _blank("neuf"), "un": first.model_copy(update={"name": "un bis"})},
    )
    commands = check(old, new)
    assert commands[0] == "delete rulebase security rules deux"
    assert commands[1] == 'rename rulebase security rules un to "un bis"'
    assert "move rulebase security rules neuf top" in commands
    rollback = check(new, old)
    assert "move rulebase security rules deux after un" in rollback
    # Une règle ajoutée en fin de base y est déjà.
    assert not any(c.startswith("move") for c in check(side(first), side(first, second)))


def test_random_changes_always_reach_the_target() -> None:
    rng = random.Random(7)  # noqa: S311 - jeu d'essai reproductible
    for _ in range(300):
        keys = [f"r{i}" for i in range(rng.randint(0, 9))]
        kept = [k for k in keys if rng.random() < 0.8]
        target = [*kept, *(f"n{i}" for i in range(rng.randint(0, 3)))]
        if rng.random() < 0.5:
            rng.shuffle(target)
        old = Side([(k, k) for k in keys], {k: _blank(k) for k in keys})
        names = {k: f"{k}-x" if rng.random() < 0.2 else k for k in target}
        drafts = {k: _blank(names[k]) for k in target if names[k] != k or k not in keys}
        new = Side([(k, names[k]) for k in target], drafts)
        check(old, new)
        check(new, Side(old.order, {k: _blank(k) for k in keys}))


def test_moves_are_minimal() -> None:
    assert moved("abcd", "abcd") == set()
    assert moved("abcd", "bcda") == {"a"}
    assert moved("abcd", "dabc") == {"d"}
    assert moved("abc", "xbyc") == set()
    assert moved("", "ab") == set()


def test_scopes() -> None:
    assert Scope().path() == "rulebase security rules"
    assert Scope(vsys="vsys2").path() == "vsys vsys2 rulebase security rules"
    pre = Scope(Stage.PRE, device_group="site a")
    assert pre.path() == 'device-group "site a" pre-rulebase security rules'
    assert Scope(Stage.POST, shared=True).path() == "shared post-rulebase security rules"
    bad = CommandWriter(Scope(Stage.PRE, device_group='x" y'), side(WEB), side()).lines()
    assert [line.note for line in bad] == [True]


@pytest.mark.parametrize(
    "value",
    [
        "",
        " bord",
        'guillemet"',
        "ligne\ndelete rulebase",
        "retour\r",
        "aide ?",
        "barre\\",
        "inverse\u202e",
        "ligne\u2028suivante",
        "nul\x00",
        f"{MARKER_PREFIX}0123456789abcdef",
    ],
)
def test_unsafe_values_are_never_written(value: str) -> None:
    assert not writable(value)
    with pytest.raises(UnwritableError):
        quote(value)
    # Dans un nom, comme dans une valeur : une note remplace la commande.
    named = WEB.model_copy(update={"name": value})
    commented = WEB.model_copy(update={"comment": value, "tags": (value,)})
    for old, new in ((side(), side(named)), (side(named), side()), (side(WEB), side(commented))):
        for line in CommandWriter(Scope(), old, new).lines():
            text = str(line)
            assert "\n" not in text and "\r" not in text and MARKER_PREFIX not in text
            assert line.note or value == "" or value.strip() not in text or value == " bord"
        assert any(line.note for line in CommandWriter(Scope(), old, new).lines())


def test_unwritable_neighbour_becomes_a_note() -> None:
    bad, good = _blank('a"b'), _blank("bon")
    new = Side([('a"b', 'a"b'), ("bon", "bon"), ("fin", "fin")], {"bon": good})
    old = Side([('a"b', 'a"b'), ("fin", "fin")], {})
    lines = CommandWriter(Scope(), old, new).lines()
    assert str(lines[-1]) == "# Règle « bon », position : à traiter à la main."
    renamed = CommandWriter(Scope(), side(bad), Side([('a"b', "sain")], {})).lines()
    assert [line.note for line in renamed] == [True]


def test_bare_words_and_readable_notes() -> None:
    assert quote("net-a_1.b:443/x") == "net-a_1.b:443/x"
    for special in ("[", "]", "-option", "a|b", "#x", "é"):
        assert quote(special) == f'"{special}"'
    assert readable(f"a\nb {MARKER_PREFIX}0123456789abcdef") == "a\ufffdb (secret masqué)"


def test_long_lists_are_split() -> None:
    names = tuple(f"h{i}" for i in range(45))
    commands = check(side(WEB), side(WEB.model_copy(update={"sources": names})))
    assert sum(" source [" in c for c in commands) == 3
