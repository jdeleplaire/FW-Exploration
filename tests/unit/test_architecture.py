"""Règles d'architecture vérifiées par analyse du code source.

* lxml n'est importé que par ``fwaudit.core.xml`` (fabrique d'analyseur durcie unique) ;
* aucune construction dangereuse (``eval``, ``exec``, ``pickle``, ``marshal``, ``shell=True``) ;
* aucun parseur n'importe un renderer et réciproquement : toute conversion passe par le NIR.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "fwaudit"
FORBIDDEN_MODULES = {"pickle", "marshal", "shelve", "dill", "ctypes", "cffi", "code", "runpy"}
# Aucun processus enfant.
FORBIDDEN_MODULES |= {"subprocess", "multiprocessing", "concurrent.futures.process", "pty"}
FORBIDDEN_OS = {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "startfile"}
# Aucun client réseau ; seule exception, la sonde de santé, qui interroge 127.0.0.1.
NETWORK_MODULES = {"socket", "http.client", "urllib.request", "ftplib", "smtplib", "xmlrpc"}
NETWORK_MODULES |= {"requests", "httpx", "httpx2", "aiohttp", "urllib3"}
NETWORK_ALLOWED = {("cli/main.py", "http.client")}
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


def test_no_child_process_and_no_network_client() -> None:
    problems: list[str] = []
    for path, tree in _modules():
        name = path.relative_to(SRC).as_posix()
        problems += [
            f"{name}: {module}"
            for module in sorted(_imported(tree) & NETWORK_MODULES)
            if (name, module) not in NETWORK_ALLOWED
        ]
        problems += [
            f"{name}:{node.lineno}: os.{node.attr}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
            and (node.attr in FORBIDDEN_OS or node.attr.startswith(("exec", "spawn")))
        ]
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


# Le domaine (modèle neutre, audit, rapports) ne dépend ni de la base ni du web : il reste
# testable et réutilisable seul.
DOMAIN_PACKAGES = {"model", "audit", "reports"}
INFRASTRUCTURE = (
    "fwaudit.db",
    "fwaudit.web",
    "fwaudit.api",
    "fwaudit.imports",
    "fwaudit.cli",
    "sqlalchemy",
    "fastapi",
    "starlette",
    "sqlite3",
)
UNSAFE_YAML = {"load", "load_all", "unsafe_load", "unsafe_load_all", "full_load", "full_load_all"}
UNSAFE_YAML |= {"Loader", "UnsafeLoader", "FullLoader", "add_constructor", "add_multi_constructor"}


def test_domain_does_not_depend_on_infrastructure() -> None:
    problems = [
        f"{path.relative_to(SRC).as_posix()} → {name}"
        for path, tree in _modules()
        if path.relative_to(SRC).parts[0] in DOMAIN_PACKAGES
        for name in _imported(tree)
        if name.startswith(INFRASTRUCTURE)
    ]
    assert problems == []


def test_yaml_is_only_read_with_safe_load() -> None:
    """Le chargeur YAML complet construit des objets Python arbitraires : seul ``safe_load``."""
    problems: list[str] = []
    for path, tree in _modules():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "yaml"
                and node.attr in UNSAFE_YAML
            ):
                problems.append(f"{path}:{node.lineno}: yaml.{node.attr}")
            if isinstance(node, ast.ImportFrom) and node.module == "yaml":
                problems.append(f"{path}:{node.lineno}: from yaml import …")
    assert problems == []
