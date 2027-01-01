"""Tests des outils qui assemblent le paquet hors ligne, et de la cohérence des guides."""

from __future__ import annotations

import io
import json
import re
import runpy
import tarfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import fwaudit

ROOT = Path(__file__).resolve().parents[2]
GUIDES = sorted((ROOT / "docs" / "guides").glob("*.md"))
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def function(script: str, name: str) -> Callable[..., Any]:
    found: Callable[..., Any] = runpy.run_path(str(ROOT / "scripts" / script))[name]
    return found


def test_one_version_everywhere() -> None:
    compose = (ROOT / "deploy" / "docker" / "compose.yaml").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert fwaudit.__version__ == VERSION
    assert f"fwaudit:${{FWAUDIT_VERSION:-{VERSION}}}" in compose
    assert f'FWAUDIT_VERSION: "{VERSION}"' in workflow
    for unit in (ROOT / "deploy" / "podman").glob("*.container"):
        assert f"/fwaudit:{VERSION}\n" in unit.read_text(encoding="utf-8"), unit.name
    for guide in GUIDES:
        named = re.findall(r"(?:fwaudit[:-]|\bv)(\d+\.\d+\.\d+)", guide.read_text(encoding="utf-8"))
        assert set(named) <= {VERSION}, guide.name


def test_guide_uses_the_scanner_of_the_ci() -> None:
    """Le guide « depuis GitHub » emploie le Grype et les commandes de la CI."""
    workflow = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "guides" / "depuis-github.md").read_text(encoding="utf-8")
    version = re.search(r'GRYPE_VERSION: "(.+)"', workflow)
    digest = re.search(r"GRYPE_SHA256: (\w{64})", workflow)
    assert version is not None
    assert digest is not None
    assert f"GRYPE={version[1]}\n" in guide
    assert digest[1] in guide
    for image in (
        f"docker build -t fwaudit:{VERSION}",
        "podman build --format docker -t docker.io",
    ):
        assert image in guide
    for command in re.findall(r"^podman build .*$", guide, flags=re.M):
        assert command.replace(VERSION, "${FWAUDIT_VERSION}") in workflow.replace('"', "")
    assert f"scripts/build_package.sh {VERSION} ssi paquet" in guide


def test_guides_links_resolve() -> None:
    assert {"installation.md", "mise-a-jour.md", "sauvegarde.md"} <= {g.name for g in GUIDES}
    for guide in GUIDES:
        for target in re.findall(r"\]\(([^)#]+\.md)\)", guide.read_text(encoding="utf-8")):
            assert (guide.parent / target).is_file(), f"{guide.name} : {target}"


def test_guides_never_swallow_pasted_commands() -> None:
    """« docker compose run » lit l'entrée standard : il avalerait la suite d'un bloc collé."""
    for guide in GUIDES:
        for line in guide.read_text(encoding="utf-8").splitlines():
            if "docker compose run" in line:
                assert "--interactive=false" in line, f"{guide.name} : {line}"
            if "podman healthcheck run" in line:
                assert "< /dev/null" in line, f"{guide.name} : {line}"


def test_guide_commands() -> None:
    text = (
        "```bash\na\n```\n```text\nb\n```\n<!-- essai: non -->\n```bash\nc\n```\n"
        "```bash\nd\n```\n<!-- essai: arrêt -->\n```bash\ne\n```\n"
    )
    assert function("guide_commands.py", "commands")(text) == "a\nd\n"
    section = function("guide_commands.py", "section")
    assert section("# t\n## 1. a\nx\n## 2. b\ny\n", "## 1.") == "## 1. a\nx\n"
    with pytest.raises(ValueError, match="0 section"):
        section("## 1. a\n", "## 3.")


def _scan(*matches: dict[str, Any]) -> str:
    descriptor = {"name": "grype", "version": "1", "timestamp": "2027-01-01T00:00:00Z"}
    return json.dumps({"descriptor": descriptor, "matches": matches})


def _match(severity: str, identifier: str, *fixes: str) -> dict[str, Any]:
    return {
        "vulnerability": {"id": identifier, "severity": severity, "fix": {"versions": fixes}},
        "artifact": {"name": "lib", "version": "1"},
    }


@pytest.mark.parametrize("severity", ["High", "Critical"])
def test_scan_report(tmp_path: Path, severity: str) -> None:
    render = function("scan_report.py", "render")
    good, bad = tmp_path / "bon.json", tmp_path / "mauvais.json"
    good.write_text(_scan(_match("Low", "CVE-1"), _match("Medium", "CVE-2", "1.1")))
    bad.write_text(_scan(_match("Low", "CVE-1"), _match(severity, "CVE-3")))
    text = render([good])
    assert "**conforme**" in text and "2027-01-01T00:00:00Z" in text
    assert text.index("| moyenne | CVE-2 | lib | 1 | 1.1 |") < text.index("| basse | CVE-1 |")
    assert "**NON CONFORME : 1 haute(s) ou critique(s)**" in render([good, bad])


@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_image_digests(tmp_path: Path, engine: str) -> None:
    path = tmp_path / "image.tar"
    expected = {"image": "fwaudit:1", "configuration": "sha256:bb"}
    files: dict[str, Any] = {"manifest.json": [{"RepoTags": ["fwaudit:1"], "Config": "bb.json"}]}
    if engine == "docker":
        files["manifest.json"][0]["Config"] = "blobs/sha256/bb"
        files["index.json"] = {"manifests": [{"digest": "sha256:aa"}]}
        expected["manifeste"] = "sha256:aa"
    with tarfile.open(path, "w") as archive:
        for name, content in files.items():
            data = json.dumps(content).encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    assert function("image_digests.py", "digests")(path) == expected
