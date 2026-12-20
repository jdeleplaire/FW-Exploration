"""Critère de sortie de la phase 5.2 : aller-retour ``FortiOS → NIR → FortiOS → NIR`` équivalent.

Également : rendu stable, secrets remplacés par des marqueurs, et robustesse par propriétés
(ADR-0008) — octets aléatoires et mutations de l'arbre CLI des fixtures.
"""

import contextlib
import copy
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, note, settings
from hypothesis import strategies as st

from fwaudit.core.errors import ValidationError
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.fortinet.parser import INCOHERENT
from fwaudit.renderers.fortinet import FortiosRenderer
from fwaudit.vendors import fortinet_cli as cli
from tests.unit.parsers.fortinet.conftest import FIXTURES, parse_bytes

FIXTURE_FILES = sorted(FIXTURES.glob("*.conf"))


def roundtrip(data: bytes) -> tuple[ParseResult, ParseResult, str]:
    """Analyse, rend, puis réanalyse ``data``."""
    first = parse_bytes(data)
    rendered = FortiosRenderer().render(first.document).text
    return first, parse_bytes(rendered.encode()), rendered


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.stem)
def test_roundtrip_is_equivalent(path: Path) -> None:
    first, second, _ = roundtrip(path.read_bytes())
    assert nir_equivalent(first.document, second.document)
    assert first.report.issues  # chaque fixture exerce au moins un point de rapport


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.stem)
def test_rendering_is_stable(path: Path) -> None:
    _, second, rendered = roundtrip(path.read_bytes())
    assert FortiosRenderer().render(second.document).text == rendered


@pytest.mark.parametrize(
    ("name", "secrets", "count"),
    [
        ("fortigate.conf", ("NotARealHashValue", "AnotherFakeHash", "synthetic-community"), 3),
        ("multi_vdom.conf", ("SH2ThirdFakeHash", "FakeRadiusSecret"), 2),
        ("edge_cases.conf", ("FakeSnmpAuth", "EdgeCaseFakeHash", "community-v2c"), 4),
    ],
)
def test_rendered_file_keeps_secret_markers_only(
    name: str, secrets: tuple[str, ...], count: int
) -> None:
    _, _, rendered = roundtrip((FIXTURES / name).read_bytes())
    for secret in secrets:
        assert secret not in rendered
    assert rendered.count("FWAUDIT-SECRET-REF:") == count


def test_kept_sections_stay_before_policies() -> None:
    _, _, rendered = roundtrip((FIXTURES / "edge_cases.conf").read_bytes())
    lines = rendered.splitlines()
    policy = lines.index("config firewall " + "policy")
    assert lines.index("config firewall schedule group") < policy
    assert lines.index("config firewall schedule onetime") < lines.index(
        "config firewall schedule group"
    )
    _, _, single = roundtrip((FIXTURES / "fortigate.conf").read_bytes())
    lines = single.splitlines()
    assert lines.index("config firewall local-in-policy") > lines.index(
        "config firewall " + "policy"
    )


MUTATED_VALUES = ["all", "", "x y", "0", "65536", "enable", "disable", "192.0.2.5", "any", "ALL"]


def _mutate(data: st.DataObject, root: cli.Node) -> None:
    """Supprime ou duplique un bloc, supprime ou remplace la valeur d'un réglage."""
    nodes = [node for node in cli.walk(root) if node.parent is not None]
    if not nodes:
        return
    victim = data.draw(st.sampled_from(nodes), label="bloc")
    parent = victim.parent
    assert parent is not None
    operation = data.draw(st.sampled_from(["delete", "duplicate", "unset", "value"]))
    where = "/".join([*cli.path_names(victim), victim.name])
    if operation == "delete":
        parent.children.remove(victim)
    elif operation == "duplicate":
        clone = copy.deepcopy(victim, {id(parent): parent})  # sans copier l'arbre parent
        parent.children.insert(parent.children.index(victim) + 1, clone)
    elif victim.settings:
        slot = data.draw(st.sampled_from(sorted(victim.settings)))
        where += f" {slot}"
        if operation == "unset":
            del victim.settings[slot]
        else:
            value = data.draw(st.sampled_from(MUTATED_VALUES))
            victim.settings[slot].values = cli.tokens([value])
            where += f" = {value!r}"
    note(f"{operation} {where}")


@settings(deadline=3000, suppress_health_check=[HealthCheck.too_slow], max_examples=150)
@given(st.data())
def test_roundtrip_survives_random_mutations(data: st.DataObject) -> None:
    """Muter une fixture (suppression, doublon, valeur piégée) garde l'aller-retour équivalent.

    Un refus est admis s'il est métier, jamais un NIR incohérent.
    """
    path = data.draw(st.sampled_from(FIXTURE_FILES))
    root = cli.parse(path.read_text(encoding="utf-8"))
    for _ in range(data.draw(st.integers(1, 3))):
        _mutate(data, root)
    try:
        first, second, _ = roundtrip(cli.dump(root).encode())
    except ValidationError as error:
        assert INCOHERENT not in str(error)
        return
    assert nir_equivalent(first.document, second.document)


@settings(deadline=2000, max_examples=200)
@given(st.binary(max_size=2048))
def test_random_bytes_never_crash(payload: bytes) -> None:
    with contextlib.suppress(ValidationError):
        parse_bytes(payload)


WORDS = st.sampled_from(
    ["config", "edit", "next", "end", "set", "unset", "append", '"a b"', "all", "x", "1", "#c"]
)


@settings(deadline=2000, max_examples=200)
@given(st.lists(st.lists(WORDS, min_size=1, max_size=4), max_size=30))
def test_random_commands_parse_or_are_refused(lines: list[list[str]]) -> None:
    payload = "config system global\nend\n" + "\n".join(" ".join(words) for words in lines)
    try:
        first, second, _ = roundtrip(payload.encode())
    except ValidationError as error:
        assert INCOHERENT not in str(error)
        return
    assert nir_equivalent(first.document, second.document)
