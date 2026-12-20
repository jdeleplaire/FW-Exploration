"""Règles d'architecture vérifiées par analyse du code source (ADR-0008, §5 du prompt maître).

* lxml n'est importé que par ``fwaudit.core.xml`` (fabrique d'analyseur durcie unique) ;
* aucune construction dangereuse (``eval``, ``exec``, ``pickle``, ``marshal``, ``shell=True``) ;
* aucun parseur n'importe un renderer et réciproquement : toute conversion passe par le NIR.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "fwaudit"
FORBIDDEN_MODULES = {"pickle", "marshal", "shelve", "dill"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}


def _modules() -> list[tuple[Path, ast.Module]]:
    return [(path, ast.parse(path.read_text(encoding="utf-8"))) for path in SRC.rglob("*.py")]


def _imported(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_lxml_is_only_used_by_the_safe_xml_module() -> None:
    offenders = [
        path.relative_to(SRC).as_posix()
        for path, tree in _modules()
        if any(name.split(".")[0] == "lxml" for name in _imported(tree))
    ]
    assert offenders == ["core/xml.py"]


def test_no_standard_library_xml_parsing() -> None:
    offenders = [
        path.relative_to(SRC).as_posix()
        for path, tree in _modules()
        if any(name.startswith("xml.") or name == "xml" for name in _imported(tree))
    ]
    assert offenders == []


def test_no_dangerous_constructs() -> None:
    problems: list[str] = []
    for path, tree in _modules():
        if _imported(tree) & FORBIDDEN_MODULES:
            problems.append(f"{path}: module interdit")
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in FORBIDDEN_CALLS
            ):
                problems.append(f"{path}:{node.lineno}: appel {node.func.id}")
            if isinstance(node, ast.keyword) and node.arg == "shell":
                problems.append(f"{path}:{node.lineno}: shell=")
    assert problems == []


def test_parsers_and_renderers_only_meet_through_the_nir() -> None:
    problems: list[str] = []
    for path, tree in _modules():
        package = path.relative_to(SRC).parts[0]
        imported = _imported(tree)
        if package == "parsers" and any(n.startswith("fwaudit.renderers") for n in imported):
            problems.append(str(path))
        if package == "renderers" and any(n.startswith("fwaudit.parsers") for n in imported):
            problems.append(str(path))
    assert problems == []
