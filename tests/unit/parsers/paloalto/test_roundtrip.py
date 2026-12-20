"""Critère de sortie de la phase 3 : aller-retour ``natif → NIR → natif → NIR`` équivalent.

Également : rendu stable (rendre deux fois donne le même texte) et robustesse par propriétés
(ADR-0008) — entrées aléatoires et mutations de fixtures, avec un délai maximal par exemple.
"""

import contextlib
import copy
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from fwaudit.core import xml
from fwaudit.core.errors import ValidationError
from fwaudit.model.equivalence import nir_equivalent
from fwaudit.parsers.base import ParseResult
from fwaudit.parsers.paloalto.parser import INCOHERENT
from fwaudit.renderers.paloalto import PanosRenderer

from .conftest import FIXTURES, parse_bytes

FIXTURE_FILES = sorted(FIXTURES.glob("*.xml"))
TEMPLATE = (FIXTURES / "snippets" / "device_template.xml").read_text()


def roundtrip(data: bytes) -> tuple[ParseResult, ParseResult, str]:
    """Analyse, rend, puis réanalyse ``data``."""
    first = parse_bytes(data)
    rendered = PanosRenderer().render(first.document).text
    return first, parse_bytes(rendered.encode()), rendered


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.stem)
def test_roundtrip_is_equivalent(path: Path) -> None:
    first, second, _ = roundtrip(path.read_bytes())
    assert nir_equivalent(first.document, second.document)
    assert first.report.issues  # chaque fixture exerce au moins un point de rapport


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.stem)
def test_rendering_is_stable(path: Path) -> None:
    _, second, rendered = roundtrip(path.read_bytes())
    assert PanosRenderer().render(second.document).text == rendered


def test_rendered_file_keeps_secret_markers_only() -> None:
    _, _, rendered = roundtrip((FIXTURES / "multi_vsys.xml").read_bytes())
    assert "NotARealHashValue" not in rendered
    assert "synthetic-community" not in rendered
    assert rendered.count("FWAUDIT-SECRET-REF:") == 4


def test_virtual_router_without_routes_is_kept() -> None:
    """Un routeur virtuel sans route, même en double, survit à l'aller-retour.

    Régression trouvée par mutation : l'entrée vide était lue sans rien produire, et son doublon
    disparaissait au second passage.
    """
    root = xml.parse_bytes((FIXTURES / "single_vsys.xml").read_bytes())
    xml.strip_whitespace(root)
    table = next(root.iter("routing-table"))
    router = table.getparent()
    assert router is not None
    router.remove(table)
    router.addnext(copy.deepcopy(router))
    first, second, rendered = roundtrip(xml.to_text(root).encode())
    assert nir_equivalent(first.document, second.document)
    assert rendered.count(f'<entry name="{router.get("name")}"/>') == 2


MUTATED_TEXTS = ["any", "", "x y", "0", "65536", "yes", "no", "192.0.2.5", "2001:db8::/129"]


def _mutate(data: st.DataObject, root: xml.Element) -> None:
    """Supprime, duplique un sous-arbre, ou remplace le texte d'une feuille."""
    nodes = [node for node in root.iter() if node.getparent() is not None]
    if not nodes:
        return
    victim = data.draw(st.sampled_from(nodes))
    parent = victim.getparent()
    operation = data.draw(st.sampled_from(["delete", "duplicate", "text"]))
    if operation == "delete" and parent is not None:
        parent.remove(victim)
    elif operation == "duplicate":
        victim.addnext(copy.deepcopy(victim))
    elif not len(victim):
        victim.text = data.draw(st.sampled_from(MUTATED_TEXTS))


@settings(deadline=2000, suppress_health_check=[HealthCheck.too_slow], max_examples=150)
@given(st.data())
def test_roundtrip_survives_random_mutations(data: st.DataObject) -> None:
    """Muter une fixture (suppression, doublon, valeur piégée) garde l'aller-retour équivalent.

    Un refus est admis s'il est métier (ex. plus d'équipement), jamais un NIR incohérent.
    """
    path = data.draw(st.sampled_from(FIXTURE_FILES))
    root = xml.parse_bytes(path.read_bytes())
    xml.strip_whitespace(root)
    for _ in range(data.draw(st.integers(1, 3))):
        _mutate(data, root)
    try:
        first, second, _ = roundtrip(xml.to_text(root).encode())
    except ValidationError as error:
        assert INCOHERENT not in str(error)
        return
    assert nir_equivalent(first.document, second.document)


@settings(deadline=2000, max_examples=200)
@given(st.binary(max_size=2048))
def test_random_bytes_never_crash(payload: bytes) -> None:
    with contextlib.suppress(ValidationError):
        parse_bytes(payload)


TAGS = st.sampled_from(
    ["config", "devices", "entry", "vsys", "address", "ip-netmask", "rules", "member", "x"]
)


@st.composite
def xml_trees(draw: st.DrawFn, depth: int = 0) -> str:
    tag = draw(TAGS)
    name = draw(st.one_of(st.none(), st.sampled_from(["a", "vsys1", "192.0.2.1", "any"])))
    attributes = f' name="{name}"' if name is not None else ""
    if depth > 4 or draw(st.booleans()):
        body = draw(st.sampled_from(["", "yes", "any", "192.0.2.0/24", "1-2"]))
    else:
        body = "".join(draw(st.lists(xml_trees(depth + 1), max_size=3)))
    return f"<{tag}{attributes}>{body}</{tag}>"


@settings(deadline=2000, max_examples=200, suppress_health_check=[HealthCheck.too_slow])
@given(xml_trees())
def test_random_xml_trees_parse_or_are_refused(tree: str) -> None:
    payload = TEMPLATE.replace("__TREE__", tree)
    try:
        first, second, _ = roundtrip(payload.encode())
    except ValidationError as error:
        assert INCOHERENT not in str(error)
        return
    assert nir_equivalent(first.document, second.document)
