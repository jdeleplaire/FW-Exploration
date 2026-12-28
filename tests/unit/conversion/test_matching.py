"""Correspondance des noms d'origine et convertis."""

from __future__ import annotations

import pytest

from fwaudit.conversion.matching import keys, match, resolve_name
from fwaudit.model.base import make_id
from fwaudit.model.policy import Action, SecurityRule


def rule(name: str, scope: str = "a", comment: str | None = None) -> SecurityRule:
    ident = make_id("rule", scope, f"{name}/{comment}")
    return SecurityRule(id=ident, name=name, action=Action.ALLOW, comment=comment)


def test_keys_handle_accents_and_symbols() -> None:
    assert keys("Réseaux sociaux") == ("reseauxsociaux", "rseauxsociaux")
    assert keys("Web-1") == ("web1",)
    assert keys("###") == ("###",)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("trust", "trust"),
        ("TRUST_2", "trust"),
        ("navigation-des-u", "navigation-des-utilisateurs"),
        ("navigation-de_2", "navigation-des-utilisateurs"),
        ("trus", None),
        ("dmz", None),
    ],
)
def test_resolve_name(name: str, expected: str | None) -> None:
    assert resolve_name(name, ("trust", "navigation-des-utilisateurs")) == expected


def test_match_exact_names_win_over_numbered_ones() -> None:
    sources = [rule("web"), rule("web2")]
    targets = [rule("web2", "b"), rule("web", "b")]
    found, orphans = match(sources, [targets])
    assert not orphans
    assert [found[s.id][0].name for s in sources] == ["web", "web2"]


def test_match_duplicates_in_order_and_by_rulebase() -> None:
    """Une base ne contient une règle qu'une fois ; une autre base peut la répéter."""
    first, second = rule("dns"), rule("dns", "z")
    one, two, again = rule("dns", "b"), rule("dns_2", "b"), rule("acl #1", "c", "dns\nremarque")
    found, orphans = match([first, second], [[one, two], [again], [rule("inconnue", "d")]])
    assert found[first.id] == [one, again] and found[second.id] == [two]
    assert [o.name for o in orphans] == ["inconnue"]
